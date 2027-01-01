/**
 * /llms.txt (https://llmstxt.org): a Markdown map of OpenSphere's machine interfaces for LLMs.
 * Generated from the live tool catalog so it never drifts from what /mcp and /a2a actually serve.
 */
import { MCP_TOOLS } from "../mcp/mcp-server.js";

export function buildLlmsTxt(issuer: string): string {
  const read = MCP_TOOLS.filter((t) => !t.mutating);
  const write = MCP_TOOLS.filter((t) => t.mutating);
  const line = (t: (typeof MCP_TOOLS)[number]) => `- \`${t.name}\` (${t.minRole}${t.destructive ? ", destructive" : ""}): ${t.description}`;
  return [
    "# OpenSphere",
    "",
    `> Self-hosted multi-hypervisor virtualization control plane (VMs, clusters, DRS/HA, distributed firewall, backups, OVA export, ESXi-to-KVM planning). MCP and A2A can call the same ${MCP_TOOLS.length} tools subject to role permissions. MCP tools/list advertises core VM tools by default; set OPENSPHERE_MCP_TOOL_PROFILE=full to advertise the full role-filtered catalog.`,
    "",
    "Authenticate with an OAuth 2.0 bearer token (client_credentials for agents). Unauthenticated calls get 401 with a WWW-Authenticate header pointing at the protected-resource metadata.",
    "",
    "## Agent interfaces",
    "",
    `- [MCP server](${issuer}/mcp): Streamable HTTP, stateless; revisions 2025-03-26 through 2026-07-28`,
    `- [MCP server card](${issuer}/mcp/server-card): static server metadata (SEP-2127) for discovery before connecting`,
    `- [Agent skill](${issuer}/skills/opensphere/SKILL.md): how to operate OpenSphere safely as an agent`,
    `- [A2A agent card](${issuer}/.well-known/agent-card.json): signed A2A 1.0/0.3 card; JSON-RPC at ${issuer}/a2a, HTTP+JSON at ${issuer}/a2a/rest`,
    `- [OpenAPI](${issuer}/api/v1/openapi.json): REST API description`,
    `- [Arazzo workflows](${issuer}/api/v1/arazzo.json): multi-step workflows (safe VM power-off, ESXi-to-KVM migration plan)`,
    "",
    "## Authentication",
    "",
    `- [OAuth protected resource metadata](${issuer}/.well-known/oauth-protected-resource/mcp): RFC 9728`,
    `- [Authorization server metadata](${issuer}/.well-known/oauth-authorization-server): RFC 8414; token endpoint ${issuer}/oauth2/token`,
    "",
    "## Read-only tools",
    "",
    ...read.map(line),
    "",
    "## Mutating tools",
    "",
    ...write.map(line),
    "",
    "## Optional",
    "",
    `- [Agentic resource discovery](${issuer}/.well-known/ard.json): catalog of every interface above`,
    `- [Prometheus metrics](${issuer}/metrics): operational metrics`,
    "",
  ].join("\n");
}
