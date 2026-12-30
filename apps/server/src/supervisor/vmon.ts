/**
 * OpenSphere vMon: status of the control plane's subsystems, from real checks run when asked (not stored flags).
 * Everything runs in one process, so there is nothing to restart separately; "restart" re-runs the check.
 */
export interface SupervisedService {
  name: string;
  description: string;
  startup_type: "AUTOMATIC" | "MANUAL";
  depends_on: string[];
  status: "RUNNING" | "STOPPED" | "DEGRADED";
  health: "GREEN" | "YELLOW" | "RED";
  started_at: string;
  restarts: number;
  legacy_replaces: string;
  /** What the check found, e.g. "2 hosts connected, 114 VMs". */
  detail: string;
  checked_at: string;
}

/** A check returns "ok", "degraded" or "down" with a one-line reason. It must be cheap and must not throw. */
export type ServiceProbe = () => { state: "ok" | "degraded" | "down"; detail: string };

const DEFS: Array<Omit<SupervisedService, "status" | "health" | "started_at" | "restarts" | "detail" | "checked_at">> = [
  { name: "storage-sqlite", description: "Embedded transactional relational store (WAL)", startup_type: "AUTOMATIC", depends_on: [], legacy_replaces: "vmware-vpostgres" },
  { name: "pki-ca", description: "OpenCA internal X.509 certificate authority", startup_type: "AUTOMATIC", depends_on: ["storage-sqlite"], legacy_replaces: "vmcad + vmafdd (VECS)" },
  { name: "sso-idp", description: "OIDC 1.0 / OAuth 2.0 PKCE + TOTP MFA + RBAC + Audit", startup_type: "AUTOMATIC", depends_on: ["storage-sqlite", "pki-ca"], legacy_replaces: "vmdird + vmware-sts + lookupsvc" },
  { name: "fleet-core", description: "Cluster, host and VM lifecycle engine", startup_type: "AUTOMATIC", depends_on: ["storage-sqlite", "sso-idp"], legacy_replaces: "vpxd + vpxd-svcs" },
  { name: "inventory-sync", description: "Imports and refreshes VMs and live usage from vCenter every minute", startup_type: "AUTOMATIC", depends_on: ["fleet-core"], legacy_replaces: "vpxd inventory service" },
  { name: "console-broker", description: "One-time ticket broker and RFB console relay (ESXi WEBMKS, QEMU VNC)", startup_type: "AUTOMATIC", depends_on: ["sso-idp", "fleet-core"], legacy_replaces: "WebMKS / rhttpproxy MKS" },
  { name: "content-library", description: "OVF/OVA/ISO template repository", startup_type: "AUTOMATIC", depends_on: ["storage-sqlite", "fleet-core"], legacy_replaces: "vmware-content-library (vdcs)" },
  { name: "telemetry-engine", description: "VM CPU/memory from the hypervisors and the Prometheus /metrics exporter", startup_type: "AUTOMATIC", depends_on: ["fleet-core"], legacy_replaces: "vstats + perfcharts" },
  { name: "open-sdn-dfw", description: "L3/L4 microsegmentation firewall (nftables on hostd hosts)", startup_type: "AUTOMATIC", depends_on: ["fleet-core"], legacy_replaces: "NSX Distributed Firewall" },
  { name: "ai-mcp-gateway", description: "MCP JSON-RPC 2.0 server with OAuth2 client_credentials and dry-run", startup_type: "AUTOMATIC", depends_on: ["sso-idp", "fleet-core"], legacy_replaces: "None" },
  { name: "api-gateway", description: "REST /api/v1, OpenAPI and the web console", startup_type: "AUTOMATIC", depends_on: ["sso-idp", "fleet-core", "console-broker", "ai-mcp-gateway"], legacy_replaces: "rhttpproxy + envoy + vapi-endpoint + vsphere-ui" },
];

export class ServiceSupervisor {
  private readonly startedAt = new Date().toISOString();
  private readonly restartCounts = new Map<string, number>();
  private readonly restartHandlers = new Map<string, () => void>();

  constructor(private probes: Partial<Record<string, ServiceProbe>> = {}) {}

  /** Supply or replace checks after construction (the server wires them once its subsystems exist). */
  setProbes(probes: Partial<Record<string, ServiceProbe>>): void {
    this.probes = { ...this.probes, ...probes };
  }

  /** Register real restart callbacks (timer reset, pool refresh, TLS reload) for supervised subsystems. */
  setRestartHandlers(handlers: Partial<Record<string, () => void>>): void {
    for (const [k, fn] of Object.entries(handlers)) {
      if (fn) this.restartHandlers.set(k, fn);
    }
  }

  private evaluate(def: (typeof DEFS)[number]): SupervisedService {
    const probe = this.probes[def.name];
    let state: "ok" | "degraded" | "down" = "ok";
    let detail = "in-process";
    if (probe) {
      try {
        ({ state, detail } = probe());
      } catch (e) {
        state = "down";
        detail = e instanceof Error ? e.message.slice(0, 160) : "check failed";
      }
    }
    return {
      ...def,
      status: state === "down" ? "STOPPED" : state === "degraded" ? "DEGRADED" : "RUNNING",
      health: state === "down" ? "RED" : state === "degraded" ? "YELLOW" : "GREEN",
      started_at: this.startedAt,
      restarts: this.restartCounts.get(def.name) ?? 0,
      detail,
      checked_at: new Date().toISOString(),
    };
  }

  list(): SupervisedService[] {
    return DEFS.map((d) => this.evaluate(d));
  }

  /** Executes the registered subsystem restart hook, increments restarts counter, and re-evaluates health. */
  restart(name: string): SupervisedService | null {
    const def = DEFS.find((d) => d.name === name);
    if (!def) return null;
    const hook = this.restartHandlers.get(name);
    if (hook) hook();
    this.restartCounts.set(name, (this.restartCounts.get(name) ?? 0) + 1);
    return this.evaluate(def);
  }
}
