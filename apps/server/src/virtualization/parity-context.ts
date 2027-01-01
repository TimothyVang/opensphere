import path from "node:path";
import type { DatabaseSync } from "node:sqlite";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { AuthPrincipal, Role, SsoService } from "../sso/oidc.js";
import type { EnterpriseRbacService } from "../sso/rbac.js";
import type { FleetEngine } from "./engine.js";
import type { SdnAndDataProtection as SdnService } from "./sdn.js";
import type { HostServices } from "./host-services.js";
import type { HypervisorDriverRegistry, HypervisorHost, HypervisorVmSpec } from "../drivers/index.js";
import type { McpToolDef } from "../mcp/mcp-server.js";
import type { VcenterTransport } from "../drivers/vcenter/transport.js";

export type { SdnService };

export type JsonSchema = Record<string, unknown>;

export const DRY_RUN_PROP: JsonSchema = {
  type: "boolean",
  description: "Validate and return the execution plan without changing anything.",
};

export const SAFE_ID_PROP: JsonSchema = {
  type: "string",
  minLength: 1,
  maxLength: 64,
  pattern: "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$",
};

export function sanitizeParityError(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  return /SQLite|error:[0-9a-f]{8}:/i.test(raw) ? "Invalid request parameters." : raw;
}

export interface ParityServerContext {
  readonly db: DatabaseSync;
  readonly rbac?: EnterpriseRbacService;
  readonly sso: SsoService;
  readonly fleet: FleetEngine;
  readonly sdn: SdnService;
  readonly drivers: HypervisorDriverRegistry;
  readonly hostServices?: Pick<HostServices, "hostdHosts" | "applyDfw">;
  readonly dataDir: string;
  vcenterFor(host: HypervisorHost): VcenterTransport;
  getHost(hostId: string): HypervisorHost;
  getVmAndHost(vmId: string): { vm: Record<string, unknown>; host: HypervisorHost; spec: HypervisorVmSpec };
}

export interface ParityHttpHelpers {
  readonly req: IncomingMessage;
  readonly res: ServerResponse;
  readonly url: URL;
  readonly pathname: string;
  readonly method: string;
  readonly clientIp: string;
  requireAuth(minRole: Role): AuthPrincipal | null;
  readJsonBody(): Promise<Record<string, unknown>>;
  readRawBuffer(maxBytes?: number): Promise<Buffer>;
  sendJson(status: number, payload: unknown): void;
  sendProblem(status: number, title: string, detail: string, code?: string): void;
  replyIdem(status: number, payload: unknown): void;
}

export interface DryRunEnvelope {
  valid: boolean;
  errors: string[];
  warnings: string[];
  plan: Record<string, unknown>;
}

export type ParityRestHandler = (ctx: ParityServerContext, http: ParityHttpHelpers) => Promise<boolean>;

export interface ParityMcpModule {
  readonly tools: McpToolDef[];
  planDryRun?(
    toolName: string,
    args: Record<string, unknown>,
    ctx: ParityServerContext,
    principal: AuthPrincipal,
  ): DryRunEnvelope | Promise<DryRunEnvelope> | undefined;
  execute(
    toolName: string,
    args: Record<string, unknown>,
    ctx: ParityServerContext,
    principal: AuthPrincipal,
  ): unknown | Promise<unknown> | undefined;
}

export function buildParityServerContext(deps: {
  db: DatabaseSync;
  dbPath?: string;
  rbac?: EnterpriseRbacService;
  sso: SsoService;
  fleet: FleetEngine;
  sdn: SdnService;
  drivers: HypervisorDriverRegistry;
  hostServices?: Pick<HostServices, "hostdHosts" | "applyDfw">;
}): ParityServerContext {
  const dataDir =
    deps.dbPath && deps.dbPath !== ":memory:"
      ? path.dirname(path.resolve(deps.dbPath))
      : path.resolve(process.cwd(), ".scratch/tmp/mem-data");

  const getHost = (hostId: string): HypervisorHost => {
    const row = deps.db.prepare("SELECT * FROM hosts WHERE id = ?").get(hostId) as Record<string, unknown> | undefined;
    if (!row) throw new Error(`Host ${hostId} not found`);
    return {
      id: String(row.id),
      name: String(row.name),
      address: String(row.address),
      driver: String(row.driver) as HypervisorHost["driver"],
      cpu_cores: Number(row.cpu_cores),
      memory_mb: Number(row.memory_mb),
      hypervisor_version: String(row.hypervisor_version ?? ""),
    };
  };

  const getVmAndHost = (vmId: string): { vm: Record<string, unknown>; host: HypervisorHost; spec: HypervisorVmSpec } => {
    const vm = deps.db.prepare("SELECT * FROM vms WHERE id = ?").get(vmId) as Record<string, unknown> | undefined;
    if (!vm) throw new Error(`VM ${vmId} not found`);
    const host = getHost(String(vm.host_id));
    const ds = deps.db.prepare("SELECT mount_path FROM datastores WHERE id = ?").get(String(vm.datastore_id)) as { mount_path?: string } | undefined;
    const net = deps.db.prepare("SELECT name FROM networks WHERE id = ?").get(String(vm.network_id)) as { name?: string } | undefined;
    const spec: HypervisorVmSpec = {
      id: String(vm.id),
      external_id: typeof vm.external_id === "string" && vm.external_id ? vm.external_id : undefined,
      name: String(vm.name),
      guest_os: String(vm.guest_os),
      vcpus: Number(vm.vcpus),
      memory_mb: Number(vm.memory_mb),
      disk_gb: Number(vm.disk_gb),
      mac_address: String(vm.mac_address),
      network_name: net?.name,
      datastore_path: ds?.mount_path,
      power_state: String(vm.power_state) as HypervisorVmSpec["power_state"],
    };
    return { vm, host, spec };
  };

  return {
    db: deps.db,
    rbac: deps.rbac,
    sso: deps.sso,
    fleet: deps.fleet,
    sdn: deps.sdn,
    drivers: deps.drivers,
    ...(deps.hostServices ? { hostServices: deps.hostServices } : {}),
    dataDir,
    vcenterFor: () => deps.drivers.getEsxiAdapter().transport,
    getHost,
    getVmAndHost,
  };
}
