/**
 * Static, public discovery documents for agents and registries:
 *   - MCP Server Card (SEP-2127, experimental-ext-server-card): GET /mcp/server-card
 *   - Agentic Resource Discovery manifest (ARD proposal v0.91): GET /.well-known/ard.json
 *   - Arazzo 1.1 workflows over the REST API: GET /api/v1/arazzo.json
 *   - robots.txt with the ARD `Agentmap:` line
 * None of these may contain credentials or caller-specific data; they are served without auth.
 */
import { MCP_TOOLS, ALL_PROTOCOL_VERSIONS } from "../mcp/mcp-server.js";

export const MCP_SERVER_NAME = "io.github.TimothyVang/opensphere";
export const OPENSPHERE_VERSION = "3.1.0";
export const SERVER_CARD_MEDIA_TYPE = "application/mcp-server-card+json";
export const ARAZZO_MEDIA_TYPE = "application/vnd.oai.workflows+json";

export function buildMcpServerCard(issuer: string): Record<string, unknown> {
  return {
    $schema: "https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json",
    name: MCP_SERVER_NAME,
    title: "OpenSphere Control Plane",
    version: OPENSPHERE_VERSION,
    description: "Virtualization control plane: VMs, clusters, DRS/HA, firewall, backups, with dry-run plans.",
    websiteUrl: issuer,
    repository: { url: "https://github.com/TimothyVang/opensphere", source: "github" },
    remotes: [
      {
        type: "streamable-http",
        url: `${issuer}/mcp`,
        // Auth is OAuth 2.0 bearer, discovered via the 401 challenge and RFC 9728 metadata, not a static header.
        supportedProtocolVersions: [...ALL_PROTOCOL_VERSIONS].sort(),
      },
    ],
  };
}

/** ARD manifest. Identifiers follow urn:air:<publisher>:<namespace>:<name>. */
export function buildArdManifest(issuer: string): Record<string, unknown> {
  const publisher = new URL(issuer).host.replace(/:\d+$/, "");
  const readOnly = MCP_TOOLS.filter((t) => !t.mutating).map((t) => t.name);
  return {
    entries: [
      {
        identifier: `urn:air:${publisher}:mcp:opensphere`,
        displayName: "OpenSphere MCP server",
        type: SERVER_CARD_MEDIA_TYPE,
        url: `${issuer}/mcp/server-card`,
        description: "MCP server exposing 20 RBAC-scoped virtualization tools with validated dry-run plans.",
        capabilities: MCP_TOOLS.map((t) => t.name),
        tags: ["virtualization", "infrastructure", "mcp"],
        version: OPENSPHERE_VERSION,
        representativeQueries: ["list the powered-on virtual machines", "is the production cluster balanced", "preview powering off a VM before doing it"],
      },
      {
        identifier: `urn:air:${publisher}:a2a:opensphere`,
        displayName: "OpenSphere A2A agent",
        type: "application/a2a-agent-card+json",
        url: `${issuer}/.well-known/agent-card.json`,
        description: "Signed A2A 1.0/0.3 agent (JSON-RPC and HTTP+JSON); destructive skills require confirmation.",
        capabilities: readOnly,
        tags: ["virtualization", "a2a"],
        version: OPENSPHERE_VERSION,
        representativeQueries: ["show datacenter inventory", "evaluate a firewall rule for a packet"],
      },
      {
        identifier: `urn:air:${publisher}:skill:opensphere`,
        displayName: "OpenSphere agent skill",
        type: "application/agent-skills+md",
        url: `${issuer}/skills/opensphere/SKILL.md`,
        description: "Instructions for agents operating OpenSphere safely over MCP or A2A.",
        tags: ["skill", "virtualization"],
        version: OPENSPHERE_VERSION,
        representativeQueries: ["how do I safely power off a VM with OpenSphere", "connect my agent to OpenSphere"],
      },
      {
        identifier: `urn:air:${publisher}:api:opensphere`,
        displayName: "OpenSphere REST API",
        // ARD defines no OpenAPI type; this is the OpenAPI Initiative's registered media type.
        type: "application/vnd.oai.openapi+json",
        url: `${issuer}/api/v1/openapi.json`,
        description: "REST API for the control plane; multi-step workflows are described in Arazzo.",
        tags: ["openapi", "rest"],
        version: OPENSPHERE_VERSION,
        metadata: { arazzo: `${issuer}/api/v1/arazzo.json` },
        representativeQueries: ["create a VM through the REST API", "plan an ESXi to KVM migration"],
      },
    ],
  };
}

const p = (path: string) => `{$sourceDescriptions.opensphere.url}#/paths/${path.replace(/~/g, "~0").replace(/\//g, "~1")}`;

export function buildArazzo(issuer: string): Record<string, unknown> {
  const tokenStep = {
    stepId: "getToken",
    description: "Exchange agent client credentials for a bearer token.",
    operationPath: `${p("/oauth2/token")}/post`,
    requestBody: {
      contentType: "application/json",
      payload: { grant_type: "client_credentials", client_id: "$inputs.client_id", client_secret: "$inputs.client_secret", scope: "opensphere:api" },
    },
    successCriteria: [{ condition: "$statusCode == 200" }],
    outputs: { accessToken: "$response.body#/access_token" },
  };
  const auth = { name: "Authorization", in: "header", value: "Bearer $steps.getToken.outputs.accessToken" };
  const credentials = {
    type: "object",
    required: ["client_id", "client_secret"],
    properties: { client_id: { type: "string" }, client_secret: { type: "string" } },
  };
  return {
    arazzo: "1.1.0",
    info: { title: "OpenSphere agent workflows", version: OPENSPHERE_VERSION, description: "Multi-step REST workflows for agents that prefer OpenAPI tools over MCP/A2A." },
    sourceDescriptions: [{ name: "opensphere", url: `${issuer}/api/v1/openapi.json`, type: "openapi" }],
    workflows: [
      {
        workflowId: "inventorySnapshot",
        summary: "Authenticate and read the datacenter inventory.",
        inputs: credentials,
        steps: [
          tokenStep,
          {
            stepId: "readInventory",
            operationPath: `${p("/api/v1/inventory")}/get`,
            parameters: [auth],
            successCriteria: [{ condition: "$statusCode == 200" }],
            outputs: { summary: "$response.body#/summary" },
          },
        ],
        outputs: { summary: "$steps.readInventory.outputs.summary" },
      },
      {
        workflowId: "planEsxiToKvmMigration",
        summary: "Produce a dry-run ESXi-to-KVM migration plan without touching either host.",
        inputs: {
          ...credentials,
          required: [...credentials.required, "esxi_host_id", "target_kvm_host_id", "vm_id"],
          properties: { ...credentials.properties, esxi_host_id: { type: "string" }, target_kvm_host_id: { type: "string" }, vm_id: { type: "string" } },
        },
        steps: [
          tokenStep,
          {
            stepId: "planMigration",
            operationPath: `${p("/api/v1/hosts/{id}/migrate-from-esxi")}/post`,
            parameters: [auth, { name: "id", in: "path", value: "$inputs.esxi_host_id" }],
            requestBody: {
              contentType: "application/json",
              payload: { esxi_host_id: "$inputs.esxi_host_id", target_kvm_host_id: "$inputs.target_kvm_host_id", vm_id: "$inputs.vm_id", dry_run: true },
            },
            successCriteria: [{ condition: "$statusCode == 200" }],
            outputs: { plan: "$response.body" },
          },
        ],
        outputs: { plan: "$steps.planMigration.outputs.plan" },
      },
      {
        workflowId: "reviewAndRebalanceCluster",
        summary: "Analyze DRS imbalance, then rebalance only when recommendations exist.",
        inputs: { ...credentials, required: [...credentials.required, "cluster_id"], properties: { ...credentials.properties, cluster_id: { type: "string" } } },
        steps: [
          tokenStep,
          {
            stepId: "analyze",
            operationPath: `${p("/api/v1/clusters/{id}/drs")}/get`,
            parameters: [auth, { name: "id", in: "path", value: "$inputs.cluster_id" }],
            successCriteria: [{ condition: "$statusCode == 200" }],
            onSuccess: [
              { name: "balanced", type: "end", criteria: [{ context: "$response.body", condition: "$.recommendations.length == 0", type: "jsonpath" }] },
              { name: "imbalanced", type: "goto", stepId: "rebalance" },
            ],
            outputs: { recommendations: "$response.body#/recommendations" },
          },
          {
            stepId: "rebalance",
            operationPath: `${p("/api/v1/clusters/{id}/drs/rebalance")}/post`,
            parameters: [auth, { name: "id", in: "path", value: "$inputs.cluster_id" }],
            requestBody: { contentType: "application/json", payload: {} },
            successCriteria: [{ condition: "$statusCode == 200" }],
            outputs: { migrations: "$response.body#/migrations_executed" },
          },
        ],
      },
    ],
  };
}

export function buildRobotsTxt(issuer: string): string {
  return ["User-agent: *", "Disallow: /api/", "Disallow: /oauth2/", "", `Agentmap: ${issuer}/.well-known/ard.json`, ""].join("\n");
}
