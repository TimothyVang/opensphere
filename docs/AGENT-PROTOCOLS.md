# Agent protocols

[Quickstart](../README.md#quickstart) · [Operator reference](OPERATIONS.md) · [Client setup](../skills/opensphere/SKILL.md)

Both protocols call the full RBAC-scoped tool catalog through one code path (`OpenSphereMcpHandler.callTool`), so RBAC, argument validation, `dry_run`, and audit logging are identical. Neither endpoint runs an LLM; requests are structured and execute deterministically. `tests/agent-protocols.test.ts` checks the wire formats and runs the official `@modelcontextprotocol/sdk` and `@a2a-js/sdk` clients against a live server.

## Model Context Protocol

`POST /mcp` (Streamable HTTP, stateless, JSON responses)

- **stdio, sample fleet only:** `npm run -s demo:mcp` serves the same tool catalog as newline-delimited JSON-RPC on stdin/stdout, as the sample administrator. It opens no port, uses a temporary database with live drivers off, and exits when stdin closes. A real fleet is reached only over authenticated HTTP.
- Revisions `2025-03-26`, `2025-06-18`, `2025-11-25` (version negotiated in `initialize`) and stateless `2026-07-28` (`server/discover`, `resultType`, `ttlMs`/`cacheScope` on list and read results, `io.modelcontextprotocol/serverInfo` in result `_meta`). An unsupported version, in the `MCP-Protocol-Version` header or in `_meta`, gets `-32022`; an `Mcp-Method` header that disagrees with the body gets 400.
- **MCP Apps** (`io.modelcontextprotocol/ui` extension): `opensphere_list_vms` links `ui://opensphere/vm-dashboard`, a self-contained interactive VM table that hosts render inline. Its "Preview power off" button only issues `dry_run` calls through the host.
- Notifications get 202 with no body; `ping`; JSON-RPC batches; `-32700` on parse errors; `GET`/`DELETE` get 405; a disallowed `Origin` gets 403.
- Every tool has `title`, `annotations` (`readOnlyHint`/`destructiveHint`/`idempotentHint`/`openWorldHint`), and `outputSchema`. Results carry `structuredContent` plus a compact JSON text copy. Bad arguments and tool failures return `isError: true`.
- `tools/list` advertises core VM tools by default; `OPENSPHERE_MCP_TOOL_PROFILE=full` restores the full role-filtered list. The web console's WebMCP registration and MCP Tool Runner use that same list. Both profiles use the same authorization for `tools/call`. The full catalog is documented at `/llms.txt`; A2A discovery is unchanged.
- Token-efficient reads: `opensphere_inventory` defaults to `detail: "summary"`; `opensphere_list_vms` supports `power_state`/`host_id`/`name_contains` filters, `fields` projection, and `limit`/`cursor` paging.
- `dry_run: true` checks every referenced entity and returns `{valid, errors, warnings, plan}` without changing anything.

### Fleet missions

Page `opensphere_fleet_health` with `limit` and `cursor` until `next_cursor` is null. Use `opensphere_propose_fleet_mission` with `dry_run: true` first, then omit `dry_run` to submit the reviewed parameters. A proposal does not execute. There is no approval tool: an administrator approves in the console and enters their password. Poll `opensphere_fleet_status` with `mission_id` for each worker’s evidence. A worker in state `unknown` has an unconfirmed driver outcome: do not retry it, ask an administrator to check the VM and release it. Existing individual tools retain their own authorization; mission approval is not a blanket policy on all VM operations.

```json
{
  "action": "guest",
  "vm_ids": ["vm-101", "vm-103"],
  "assignments": [
    {"vm_id": "vm-101", "command": ["echo", "job-a"]},
    {"vm_id": "vm-103", "command": ["echo", "job-b"]}
  ],
  "verify_command": ["hostname"],
  "checkpoint": true,
  "concurrency": 1,
  "dry_run": true
}
```

Alternatively supply one `command` for all targets. Other actions: `inspect`, `start`, `shutdown`, `snapshot` and `restore` (last two require `snapshot_name`). The web workspace reads `GET /api/v1/fleet-operator`, submits plans to `POST /api/v1/fleet-operator/propose` and uses `POST /api/v1/fleet-operator/control` for [administrator controls](OPERATIONS.md#mission-control). The `approve`, `resume`, `release` and `resolve` controls also need `confirm_password`, plus `confirm_totp_code` when the administrator has TOTP enrolled. Agents cannot use this endpoint.

### Host services

- **Host services on OpenSphere bare-metal hosts (`hostd` driver):** these tools are also A2A skills.
  - **Read:** `opensphere_host_services_status` (health, Secure Boot, host-profile restore, segments, HA), `opensphere_ha_status`, `opensphere_replication_status`.
  - **Change:** `opensphere_deploy_overlay`, `opensphere_remove_overlay`, `opensphere_apply_host_firewall`, `opensphere_configure_ha`, `opensphere_disable_ha`, `opensphere_start_replication`, `opensphere_stop_replication`.
  - **Fence:** `opensphere_fence_host` powers a host off through its BMC and needs `confirm_host_name`.
  - **HA-protected VMs:** `opensphere_create_vm` (and `POST /api/v1/vms`) take `ha_protected` and `hostd_datastore` on hostd hosts. Put the disk on a datastore every host mounts; the HA agents restart the VM on a surviving host, and the next inventory sync (every minute for hostd and vCenter hosts) moves the VM to that host instead of importing a second one. If two live hosts both run the same VM (`require_fence: false`), sync follows the highest-epoch HA owner and otherwise keeps the existing host assignment so the row never ping-pongs. A VM missing from one hostd host is only dropped once every other hostd host of the cluster has answered and none runs it.
  - **Fenced or not:** in `opensphere_ha_status` a peer is `fenced` (event `ha.fence.ok`) only when its fence device confirmed power-off, and each agent also reports its own redacted `self_fence` so the UI shows every host's configured fence type even when peers are down. With `require_fence: false` and no fence device its VMs are still restarted, and the peer shows as `unfenced` (event `ha.fence.skipped`).
  - **SAN:** `opensphere_manage_host_san` (iSCSI, FC rescan, NVMe-oF, shared LVM) with `dry_run` returns the hostd call it would make, with CHAP secrets masked, or names the missing argument. Non-string portal/IQN/NQN inputs, control characters, overlong (>256 char) secrets, and incomplete CHAP credentials are rejected before anything is configured. `opensphere_list_san_multipath` reads multipath LUNs and FC HBAs.
  - **How they run:** they fan out to every hostd host of a cluster. A `dry_run` builds the exact per-host calls without contacting any host, with fence passwords redacted. Fence credentials go to the hosts or the BMC and are never stored.
  - **Bounds:** schema `maxLength`, `pattern` and `maxProperties` are enforced, not just advertised.

## Agent2Agent

The bindings share one task engine. Find the signed card at `/.well-known/agent-card.json` (public, `ETag` + `Cache-Control`).

- **JSON-RPC** `POST /a2a`: A2A **1.0** (`SendMessage`, `SendStreamingMessage`, `GetTask`, `ListTasks`, `CancelTask`, `SubscribeToTask`, `GetExtendedAgentCard`) when `A2A-Version: 1.0` is sent; **0.3** (`message/send`, `message/stream`, `tasks/get`, ... with `kind` discriminators) when the header is absent, as the spec requires. Unsupported versions get `-32009`.
- **HTTP+JSON** `/a2a/rest`: 1.0 paths from `a2a.proto` (`POST /message:send`, `POST /message:stream`, `GET /tasks`, `GET /tasks/{id}`, `POST /tasks/{id}:cancel`, `GET|POST /tasks/{id}:subscribe`, `GET /extendedAgentCard`) with `google.rpc.Status` errors (`{"error":{"code":404,"status":"NOT_FOUND","details":[ErrorInfo]}}`) and SSE events without a JSON-RPC envelope. The 0.3 paths live under `/a2a/rest/v1/...` and use the 0.3 protobuf JSON (`request`/`content`/`update`, `{task}|{msg}`, `TASK_STATE_CANCELLED`, `{code,message}` errors).
- **gRPC** (opt-in, `OPENSPHERE_A2A_GRPC_PORT`): A2A 1.0 `lf.a2a.v1.A2AService` served by the official `@a2a-js/sdk` gRPC service over the same task engine; Bearer token in the `authorization` metadata (calls without one get `UNAUTHENTICATED`); TLS whenever the HTTP server uses TLS. Advertised on the card as a `GRPC` interface once bound.
- One card serves both versions: `supportedInterfaces` lists JSON-RPC and HTTP+JSON at 1.0 and 0.3 (plus gRPC at 1.0 when enabled), and it also carries the 0.3 top-level fields (`url`, `preferredTransport`, `additionalInterfaces`). The public card lists read-only skills; `GetExtendedAgentCard` returns the skills the caller's role may use. `/.well-known/agent.json` returns the same card plus OpenSphere's own fields.
- **Signed cards** (spec §8.4): every card carries a flattened-JWS `signatures` entry (`RS256`, `typ: JOSE`, `kid`, `jku`). The payload is the RFC 8785 canonical 1.0 card produced by `@a2a-js/sdk`'s `canonicalizeAgentCard`, so it matches what verifiers compute. The signing key is dedicated to cards (table `a2a_card_keys`, never used for OIDC tokens), persists across restarts, and is published at `/.well-known/a2a-card-jwks.json`. Only 1.0 schema fields are covered by the signature; the 0.3 compatibility fields are not.
- Invoke a skill with a data part `{"skill":"opensphere_list_vms","arguments":{"limit":10}}` or text `opensphere_list_vms {"limit":10}`. Results are `application/json` artifacts plus a one-line text summary (compact JSON text if `acceptedOutputModes` is text-only).
- Destructive skills (`power_vm`, `ha_failover`, `prune_backups`) return `TASK_STATE_INPUT_REQUIRED` with the validated plan as an artifact; reply on the task with `{"confirm":true}` / `"confirm"` to run it or `{"confirm":false}` / `"cancel"` to cancel. Send `"confirm": true` with the request to skip that round trip.
- Tasks persist in SQLite (`a2a_tasks`) and are scoped to the caller; another principal's task returns `TaskNotFound`.
- **Live hypervisor work** (non-simulator hosts) keeps a task `TASK_STATE_WORKING` until the driver answers, then `COMPLETED` (with `driver_tasks` in the artifact) or `FAILED` with the driver's error. Blocking requests wait (1.0 `returnImmediately: false`, 0.3 `blocking: true`, both the default); otherwise follow the task with `GetTask`, `SubscribeToTask`, streaming, or push. A task waiting on a hypervisor is not cancelable (`TaskNotCancelable`). MCP `tools/call` waits too and returns `isError` if the driver failed.
- **Push notifications** (`Create/Get/List/DeleteTaskPushNotificationConfig`, 0.3 `tasks/pushNotificationConfig/*`, REST `/tasks/{id}/pushNotificationConfigs`, or inline `configuration.taskPushNotificationConfig`): each state change is POSTed as a `StreamResponse` (1.0) or `Task` (0.3) with `Authorization: <scheme> <credentials>` and `X-A2A-Notification-Token`. Webhooks must be `https` and resolve to public addresses (private, loopback, link-local, CGNAT and metadata ranges are refused, and the connection is pinned to the validated address); `OPENSPHERE_A2A_PUSH_ALLOW_HOSTS` allowlists `host[:port]` entries (which may then use `http` and private addresses). 10 s timeout, 3 attempts with backoff, ordered per config; configs end with the task. Stored credentials are redacted on read. Config ids are per owner and task (a client-chosen id already used elsewhere is refused), and configs cannot be added to finished tasks.
- **Restarts:** background driver work does not survive a restart, so on startup any engine task still `running` becomes `error` and any A2A task waiting on it becomes `TASK_STATE_FAILED` ("outcome unknown; check the host"), with webhooks notified.

## Discovery and observability

The server generates public discovery documents from the tool catalog. Clients can use `ETag` for cache validation.

| Standard | Where |
|---|---|
| MCP Server Card (SEP-2127) | `GET /mcp/server-card` (`application/mcp-server-card+json`) |
| MCP Registry metadata | `server.json` (schema `2025-12-11`, templated `https://{host}/mcp` remote; not published) |
| Agentic Resource Discovery (proposal v0.91) | `GET /.well-known/ard.json`, `<link rel="ard">` in the console, `Agentmap:` in `/robots.txt` |
| llms.txt | `GET /llms.txt` |
| Agent Skills | `skills/opensphere/SKILL.md`, also served at `GET /skills/opensphere/SKILL.md` |
| Arazzo 1.1 workflows | `GET /api/v1/arazzo.json` (inventory snapshot, dry-run ESXi-to-KVM plan, DRS review-then-rebalance) |
| AGENTS.md | `AGENTS.md` (loaded by Claude Code through `CLAUDE.md` → `@AGENTS.md`) |
| WebMCP (W3C CG draft) | The web console registers the signed-in user's role-filtered tools on `document.modelContext` and unregisters them on sign-out |
| OpenTelemetry GenAI/MCP conventions | `SERVER` spans named `tools/call <tool>` with `mcp.*`, `gen_ai.*`, `jsonrpc.request.id`, `error.type`; `execute_tool <tool>` child spans for MCP and A2A; trace context continues from `params._meta.traceparent`; `mcp.server.operation.duration` histogram. Depends only on `@opentelemetry/api`, so it is a no-op until you register an SDK. |

## Authentication

**Enterprise-managed auth (ID-JAG)** — `POST /oauth2/token` accepts `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` with an Identity Assertion JWT (`typ: oauth-id-jag+jwt`, draft-ietf-oauth-identity-assertion-authz-grant-06), as used by MCP 2026-07-28 Enterprise-Managed Authorization. The assertion must come from an IdP already configured for federation (RS256/ES256 via its JWKS), name this server in `aud`, match the authenticated confidential client in `client_id`, and be fresh (≤10 min, single-use `jti`). The user is JIT-mapped like federation, but never takes over a local or other-IdP account; Administrator is capped at Operator unless `opensphere:admin` is granted. Enable it per client with `OPENSPHERE_ID_JAG_CLIENTS=<client_id>[,…]`. Advertised via `grant_types_supported` and `authorization_grant_profiles_supported`.

**Audience restriction** — a token whose `aud` is a resource of this server (`<issuer>/mcp` or `<issuer>/a2a`, e.g. from an ID-JAG `resource` claim) is accepted only on that resource (HTTP and gRPC); elsewhere it gets 401 `error="invalid_token"`. Tokens with other audiences (web console, client credentials, API tokens) are unchanged. **Scopes** are enforced for tokens that carry OpenSphere scopes: `opensphere:admin` or `opensphere:api` reach everything, `opensphere:mcp` alone reaches only MCP and A2A; tokens without any `opensphere:*` scope are governed by role alone.

**Federated identities** are linked by the IdP's `(issuer, sub)`; email and username are display attributes. A first sign-in never claims a local, other-IdP, already-linked, or inactive account; an unlinked account created by the same IdP before linking existed is adopted only on an exact email match.

**Discovery and auth** — 401 responses carry `WWW-Authenticate: Bearer resource_metadata=...`; RFC 9728 metadata at `/.well-known/oauth-protected-resource{,/mcp,/a2a}`; RFC 8414 metadata at `/.well-known/oauth-authorization-server`. Unknown `/.well-known/*` paths return 404 JSON (never the web UI).
