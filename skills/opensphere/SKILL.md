---
name: opensphere
description: Operate an OpenSphere virtualization control plane (VMs, vCenter/ESXi datastores, snapshot trees, alarms/performance, templates/content library, VM hardware/options, ESXi host maintenance/services/firewall, HttpNfcLease OVA/backups, vMotion/Storage vMotion, DRS/HA, distributed firewall, ESXi-to-KVM planning) over MCP or A2A. Use when asked to inspect, provision, configure, migrate, back up, or monitor virtual machines and hosts on an OpenSphere server.
license: MIT
compatibility: Needs network access to an OpenSphere 3.x server and an OAuth 2.0 bearer token (client_credentials or a user token).
metadata:
  mcp-server: io.github.TimothyVang/opensphere
  version: "3.1.0"
---

# Operating OpenSphere

OpenSphere tools are callable over MCP (`POST <server>/mcp`) and A2A (`<server>/a2a`, `<server>/a2a/rest`) with the same permissions and validation. MCP `tools/list` advertises core VM tools by default, or the full role-filtered list if the server sets `OPENSPHERE_MCP_TOOL_PROFILE=full`. See `<server>/llms.txt` for other tools and call them by name if your role permits.

## Connect

1. Get a token: `POST <server>/oauth2/token` with `grant_type=client_credentials`, your `client_id`/`client_secret`, `scope=opensphere:api`. An unauthenticated call returns 401 with `WWW-Authenticate: Bearer resource_metadata=...`, which OAuth-aware MCP clients follow automatically.
   Clients that sign a person in through the browser, such as ChatGPT, need no token: give them `<server>/mcp` and they follow that header to the sign-in page. The person picks "Look only" (`ReadOnly`) or "Look and change VMs" (`Operator`); administrator tools are never available this way.
2. MCP: add `<server>/mcp` as a Streamable HTTP server with `Authorization: Bearer <token>`. A2A: load `<server>/.well-known/agent-card.json` (signed; verify against `/.well-known/a2a-card-jwks.json`).
3. Discovery documents: `<server>/mcp/server-card`, `<server>/.well-known/ard.json`, `<server>/llms.txt`.

## Work safely

- **Read first, page small.** Use `opensphere_inventory` (summary by default) and `opensphere_list_vms` with `limit`, `fields`, and filters (`power_state`, `host_id`, `name_contains`). Follow `next_cursor` instead of requesting `detail: "full"`.
- **Dry-run every change.** All mutating tools except `opensphere_acquire_console_ticket` accept `dry_run: true` and return `{valid, errors, warnings, plan}` without changing anything. Show the plan to the user before executing anything they did not explicitly ask for.
- **Destructive tools** (such as `opensphere_power_vm`, `opensphere_delete_vm`, `opensphere_delete_all_snapshots`, `opensphere_host_power`, `opensphere_ha_failover`, `opensphere_prune_backups`) carry `destructiveHint: true`. Over A2A they return `TASK_STATE_INPUT_REQUIRED` with the plan; reply on the same task with `{"confirm": true}` only after the user agrees, or `{"confirm": false}` to cancel.
- **Errors are results.** Bad arguments and failed operations come back as `isError: true` (MCP) or `TASK_STATE_FAILED` / `TASK_STATE_REJECTED` (A2A) with a message; fix the arguments rather than retrying blindly.
- **Roles.** `ReadOnly` sees read tools only; `Operator` can change VMs, backups, and DRS; `Administrator` adds HA failover and host registration. A permission error means the token lacks the role, not that the tool is broken.

## A2A request shapes

Send a data part `{"skill": "<tool name>", "arguments": {...}}`, or a text part `<tool name> {json arguments}`. Results arrive as an `application/json` artifact plus a one-line text summary. Plain-language text that is not a tool call gets a help message listing the skills.

## Common tasks

| Goal | Call |
|---|---|
| What's running where | `opensphere_list_vms {"power_state":"poweredOn","fields":["id","name","host_id"]}` |
| Is a cluster balanced | `opensphere_drs_analyze {"cluster_id":"<id>"}` |
| Safely stop a VM | `opensphere_power_vm {"vm_id":"<id>","action":"off","dry_run":true}`, review, then repeat without `dry_run` |
| Plan ESXi to KVM | `opensphere_plan_esxi_to_kvm_migration {"esxi_host_id":"<id>","target_kvm_host_id":"<id>","vm_id":"<id>"}` |
| Check a firewall rule | `opensphere_dfw_evaluate {"src_ip":"...","dst_ip":"...","protocol":"TCP","port":443,"direction":"INGRESS"}` |
| Browse or upload datastore files | `opensphere_browse_datastore {"host_id":"<id>","datastore":"datastore1"}` or `opensphere_upload_datastore_file` |
| Inspect snapshot tree or consolidate | `opensphere_list_vm_snapshots {"vm_id":"<id>","sync":true}` / `opensphere_consolidate_vm_disks {"vm_id":"<id>"}` |
| Query vCenter events, alarms, or perf | `opensphere_list_vcenter_events {}`, `opensphere_list_alarms {}`, `opensphere_query_performance {"entity_type":"vm","entity_id":"<id>"}` |
| Deploy template or Content Library item | `opensphere_deploy_from_template {"template_vm_id":"<id>","name":"app-01"}` or `opensphere_sync_content_library` then `opensphere_deploy_library_item` |
| Edit VM NICs, controllers, or boot/Tools | `opensphere_get_vm_hardware {"vm_id":"<id>"}`, `opensphere_manage_vm_nic`, `opensphere_configure_vm_options` |
| Manage ESXi maintenance, services, firewall | `opensphere_host_maintenance {"host_id":"<id>","enabled":true,"dry_run":true}`, `opensphere_manage_esxi_service`, `opensphere_manage_esxi_firewall` |
| Inspect VM devices | `opensphere_get_vm_devices {"vm_id":"<id>"}` |
| Inspect ESXi configuration | `opensphere_get_esxi_config {"host_id":"<id>"}` |
| List scheduled tasks | `opensphere_list_scheduled_tasks {}` |
| Acquire a VMRC link | `opensphere_acquire_vmrc_link {"vm_id":"<id>"}` |
| Export/deploy OVA or disk-backed backup | `opensphere_export_vm_ova {"vm_id":"<id>"}`, `opensphere_deploy_ovf_ova`, `opensphere_backup_vm_real`, `opensphere_restore_backup` |
| Storage vMotion or Compute relocate | `opensphere_list_relocate_targets {"host_id":"<id>"}` then `opensphere_storage_migrate_vm` or `opensphere_relocate_vm` |

## vSphere 8.0 U3 operations

- Metadata and provisioning: `opensphere_get_vm_metadata`, `opensphere_manage_vm_metadata`; REST `GET|POST /api/v1/hosts/:id/metadata-catalog`, `GET|POST /api/v1/vms/:id/metadata`, `POST /api/v1/vms/wizard`, and `POST /api/v1/vms/:id/upgrade-hardware`.
- Health and diagnostics: `opensphere_get_host_health_and_logs`, `opensphere_export_diagnostic_bundle`; REST `GET /api/v1/hosts/:id/esxi/health`, `GET /api/v1/hosts/:id/esxi/logs`, `POST /api/v1/hosts/:id/esxi/support-bundle`, and `GET /api/v1/vms/:id/logs/vmware`.
- Resource pools and DRS rules: `opensphere_list_vcenter_pools_and_rules`, `opensphere_manage_vcenter_pools_and_rules`; REST `GET|POST /api/v1/hosts/:id/vcenter-resource-pools` and `GET|POST /api/v1/hosts/:id/vcenter-drs-rules`.
- Standard host networking: `opensphere_get_esxi_networking`, `opensphere_manage_esxi_networking`; REST `GET|POST /api/v1/hosts/:id/esxi/networking`. Changes to `vmk0` require explicit `allow_management_disruption: true`.
- Cross-vCenter relocation and fault tolerance: `opensphere_get_vm_fault_tolerance`, `opensphere_manage_xvc_and_ft`; REST `POST /api/v1/vms/:id/cross-vcenter-relocate` and `GET|POST /api/v1/vms/:id/fault-tolerance`. Cross-vCenter relocation requires two enrolled vCenters with explicit target credentials; FT requires at least two HA-enabled ESXi hosts and an FT-logging VMkernel adapter.
- For a vCenter with multiple ESXi hosts, supply `esxi_host_ref` when the target cannot be identified unambiguously. Use `dry_run: true` before mutations; protected or externally managed VM guards apply.
