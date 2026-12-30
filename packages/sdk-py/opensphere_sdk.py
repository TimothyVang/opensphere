"""
OpenSphere Clean-Room Python SDK v3.0 (MIT License)
Zero external dependencies — standard library only.
Drop-in modern alternative to Broadcom's fragmented pyVmomi / vSphere Automation SDKs.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional


class OpenSphereError(RuntimeError):
    def __init__(self, status: int, message: str, body: Any = None):
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.body = body


class OpenSphereClient:
    def __init__(self, base_url: str, token: Optional[str] = None, timeout: float = 15.0):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def request(self, method: str, path: str, body: Optional[Dict[str, Any]] = None, headers: Optional[Dict[str, str]] = None) -> Any:
        hdrs = {"Accept": "application/json"}
        if self.token:
            hdrs["Authorization"] = f"Bearer {self.token}"
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        if headers:
            hdrs.update(headers)
        req = urllib.request.Request(f"{self.base_url}{path}", data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw_bytes = resp.read()
                ct = resp.headers.get("Content-Type", "")
                if "application/x-tar" in ct or "application/octet-stream" in ct:
                    return raw_bytes
                raw = raw_bytes.decode("utf-8")
                if "json" in ct:
                    return json.loads(raw) if raw else {}
                return raw
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            try:
                parsed = json.loads(raw)
                msg = parsed.get("detail") or parsed.get("error") or raw
            except Exception:
                parsed = raw
                msg = raw
            raise OpenSphereError(e.code, str(msg), parsed) from e

    # ---- Auth, SSO, WebAuthn & Federation ----
    def login(self, username: str, password: str, totp_code: Optional[str] = None) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"username": username, "password": password}
        if totp_code:
            payload["totp_code"] = totp_code
        res = self.request("POST", "/api/v1/auth/login", payload)
        self.token = res["access_token"]
        return res

    def authenticate_agent(self, client_id: str, client_secret: str, scope: str = "opensphere:api") -> Dict[str, Any]:
        """OAuth 2.0 client_credentials grant for autonomous AI agents & CI."""
        res = self.request("POST", "/oauth2/token", {
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
            "scope": scope,
        })
        self.token = res["access_token"]
        return res

    def rotate_signing_key(self) -> Dict[str, Any]:
        return self.request("POST", "/api/v1/sso/keys/rotate", {})

    def webauthn_challenge(self, challenge_type: str = "authentication", user_id: Optional[str] = None) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"type": challenge_type}
        if user_id:
            payload["user_id"] = user_id
        return self.request("POST", "/api/v1/auth/webauthn/challenge", payload)

    def webauthn_authenticate(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        res = self.request("POST", "/api/v1/auth/webauthn/authenticate", payload)
        if isinstance(res, dict) and "access_token" in res:
            self.token = res["access_token"]
        return res

    def federation_start(self, idp_id: str, redirect_uri: Optional[str] = None) -> Dict[str, Any]:
        q = f"?redirect_uri={urllib.parse.quote(redirect_uri, safe='')}" if redirect_uri else ""
        return self.request("GET", f"/oauth2/federation/{urllib.parse.quote(idp_id, safe='')}/start{q}")

    # ---- OpenCA X.509v3 PKI ----
    def get_root_ca_pem(self) -> str:
        return str(self.request("GET", "/api/v1/pki/ca.pem"))

    def get_cert_chain_pem(self, cert_id: str) -> str:
        return str(self.request("GET", f"/api/v1/pki/certificates/{urllib.parse.quote(cert_id, safe='')}/chain.pem"))

    def get_crl(self) -> Dict[str, Any]:
        return self.request("GET", "/api/v1/pki/crl")

    def verify_certificate(self, pem: str) -> Dict[str, Any]:
        return self.request("POST", "/api/v1/pki/verify", {"pem": pem})

    # ---- Fleet, Multi-Hypervisor Hosts & Virtualization ----
    def inventory(self) -> Dict[str, Any]:
        return self.request("GET", "/api/v1/inventory")

    def register_host(self, **kwargs: Any) -> Dict[str, Any]:
        return self.request("POST", "/api/v1/hosts", kwargs)

    def migrate_from_esxi(self, host_id: str, **kwargs: Any) -> Dict[str, Any]:
        return self.request("POST", f"/api/v1/hosts/{urllib.parse.quote(host_id, safe='')}/migrate-from-esxi", kwargs)

    def get_vm_devices(self, vm_id: str) -> Dict[str, Any]:
        return self.request("GET", f"/api/v1/vms/{urllib.parse.quote(vm_id, safe='')}/devices")

    def unregister_vm(self, vm_id: str) -> Dict[str, Any]:
        return self.request("POST", f"/api/v1/vms/{urllib.parse.quote(vm_id, safe='')}/unregister", {})

    def register_vmx(self, host_id: str, vmx_datastore_path: str, name: Optional[str] = None, as_template: bool = False) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"vmx_datastore_path": vmx_datastore_path, "as_template": as_template}
        if name is not None:
            payload["name"] = name
        return self.request(
            "POST",
            f"/api/v1/hosts/{urllib.parse.quote(host_id, safe='')}/register-vmx",
            payload,
        )

    def get_esxi_config(self, host_id: str) -> Dict[str, Any]:
        return self.request("GET", f"/api/v1/hosts/{urllib.parse.quote(host_id, safe='')}/esxi/config")

    def configure_esxi_ntp(self, host_id: str, **kwargs: Any) -> Dict[str, Any]:
        return self.request("PATCH", f"/api/v1/hosts/{urllib.parse.quote(host_id, safe='')}/esxi/ntp", kwargs)

    def configure_esxi_syslog(self, host_id: str, **kwargs: Any) -> Dict[str, Any]:
        return self.request("PATCH", f"/api/v1/hosts/{urllib.parse.quote(host_id, safe='')}/esxi/syslog", kwargs)

    def configure_esxi_lockdown(self, host_id: str, **kwargs: Any) -> Dict[str, Any]:
        return self.request("POST", f"/api/v1/hosts/{urllib.parse.quote(host_id, safe='')}/esxi/lockdown", kwargs)

    def replace_esxi_certificate(self, host_id: str, **kwargs: Any) -> Dict[str, Any]:
        return self.request("POST", f"/api/v1/hosts/{urllib.parse.quote(host_id, safe='')}/esxi/certificate", kwargs)

    def list_scheduled_tasks(self) -> Dict[str, Any]:
        return self.request("GET", "/api/v1/scheduled-tasks")

    def create_scheduled_task(self, **kwargs: Any) -> Dict[str, Any]:
        return self.request("POST", "/api/v1/scheduled-tasks", kwargs)

    def run_scheduled_task(self, task_id: str) -> Dict[str, Any]:
        return self.request("POST", f"/api/v1/scheduled-tasks/{urllib.parse.quote(task_id, safe='')}/run", {})

    def delete_scheduled_task(self, task_id: str) -> Dict[str, Any]:
        return self.request("DELETE", f"/api/v1/scheduled-tasks/{urllib.parse.quote(task_id, safe='')}")

    def get_vmrc_link(self, vm_id: str) -> Dict[str, Any]:
        return self.request("GET", f"/api/v1/vms/{urllib.parse.quote(vm_id, safe='')}/vmrc-link")

    def list_vms(self) -> list[Dict[str, Any]]:
        return self.request("GET", "/api/v1/vms")["items"]

    def create_vm(self, **kwargs: Any) -> Dict[str, Any]:
        return self.request("POST", "/api/v1/vms", kwargs)

    def delete_vm(self, vm_id: str) -> Dict[str, Any]:
        return self.request("DELETE", f"/api/v1/vms/{urllib.parse.quote(vm_id, safe='')}")

    def power_vm(self, vm_id: str, action: str) -> Dict[str, Any]:
        return self.request("POST", f"/api/v1/vms/{vm_id}/power", {"action": action})

    def create_snapshot(self, vm_id: str, name: str, description: str = "") -> Dict[str, Any]:
        return self.request("POST", f"/api/v1/vms/{urllib.parse.quote(vm_id, safe='')}/snapshots", {"name": name, "description": description})

    def delete_snapshot(self, vm_id: str, snapshot_id: str) -> Dict[str, Any]:
        return self.request("DELETE", f"/api/v1/vms/{urllib.parse.quote(vm_id, safe='')}/snapshots/{urllib.parse.quote(snapshot_id, safe='')}")
    def clone_vm(self, vm_id: str, name: str, host_id: Optional[str] = None) -> Dict[str, Any]:
        body: Dict[str, Any] = {"name": name}
        if host_id:
            body["host_id"] = host_id
        return self.request("POST", f"/api/v1/vms/{vm_id}/clone", body)

    def migrate_vm(self, vm_id: str, host_id: str) -> Dict[str, Any]:
        return self.request("POST", f"/api/v1/vms/{vm_id}/migrate", {"host_id": host_id})

    def storage_migrate_vm(self, vm_id: str, datastore_id: str) -> Dict[str, Any]:
        return self.request("POST", f"/api/v1/vms/{vm_id}/storage-migrate", {"datastore_id": datastore_id})

    def drs_analyze(self, cluster_id: str) -> Dict[str, Any]:
        return self.request("GET", f"/api/v1/clusters/{cluster_id}/drs")

    def drs_rebalance(self, cluster_id: str) -> Dict[str, Any]:
        return self.request("POST", f"/api/v1/clusters/{cluster_id}/drs/rebalance", {})

    def dfw_evaluate(self, src_ip: str, dst_ip: str, protocol: str, port: int, direction: str = "INGRESS") -> Dict[str, Any]:
        return self.request("POST", "/api/v1/firewall/evaluate", {
            "src_ip": src_ip, "dst_ip": dst_ip, "protocol": protocol, "port": port, "direction": direction,
        })

    def export_nftables(self) -> Dict[str, Any]:
        return self.request("GET", "/api/v1/firewall/export/nftables")

    def export_ovs_flows(self) -> Dict[str, Any]:
        return self.request("GET", "/api/v1/firewall/export/ovs")

    def export_ovs(self) -> Dict[str, Any]:
        return self.export_ovs_flows()
    def export_ovf(self, vm_id: str) -> str:
        return str(self.request("GET", f"/api/v1/vms/{vm_id}/ovf"))

    def export_ova(self, vm_id: str) -> bytes:
        res = self.request("GET", f"/api/v1/vms/{vm_id}/ova", headers={"Accept": "application/x-tar"})
        if isinstance(res, bytes):
            return res
        return str(res).encode("latin1")

    def prune_backups(self, vm_id: Optional[str] = None, retention_count: int = 3) -> Dict[str, Any]:
        body: Dict[str, Any] = {"retention_count": retention_count}
        if vm_id:
            body["vm_id"] = vm_id
        return self.request("POST", "/api/v1/backups/prune", body)

    def acquire_console_ticket(self, vm_id: str) -> Dict[str, Any]:
        return self.request("POST", f"/api/v1/vms/{vm_id}/console-ticket", {})

    def list_datastores(self, host_id: Optional[str] = None) -> Dict[str, Any]:
        q = f"?host_id={urllib.parse.quote(host_id, safe='')}" if host_id else ""
        return self.request("GET", f"/api/v1/datastores{q}")

    def list_networks(self, host_id: Optional[str] = None) -> Dict[str, Any]:
        q = f"?host_id={urllib.parse.quote(host_id, safe='')}" if host_id else ""
        return self.request("GET", f"/api/v1/networks{q}")

    def browse_datastore(self, host_id: str, datastore: str, folder: Optional[str] = None) -> Dict[str, Any]:
        q = f"?folder={urllib.parse.quote(folder, safe='')}" if folder else ""
        h = urllib.parse.quote(host_id, safe="")
        ds = urllib.parse.quote(datastore, safe="")
        return self.request("GET", f"/api/v1/hosts/{h}/datastores/{ds}/files{q}")

    def list_snapshots(self, vm_id: str, sync: bool = False) -> Dict[str, Any]:
        q = "?sync=true" if sync else ""
        return self.request("GET", f"/api/v1/vms/{urllib.parse.quote(vm_id, safe='')}/snapshots{q}")

    def delete_all_snapshots(self, vm_id: str, consolidate: bool = True) -> Dict[str, Any]:
        flag = "true" if consolidate else "false"
        return self.request(
            "DELETE",
            f"/api/v1/vms/{urllib.parse.quote(vm_id, safe='')}/snapshots?consolidate={flag}",
            {"consolidate": consolidate},
        )

    def consolidate_vm_disks(self, vm_id: str) -> Dict[str, Any]:
        return self.request("POST", f"/api/v1/vms/{urllib.parse.quote(vm_id, safe='')}/snapshots/consolidate", {})

    def list_events(
        self,
        host_id: Optional[str] = None,
        vm_id: Optional[str] = None,
        limit: int = 50,
    ) -> Dict[str, Any]:
        params: Dict[str, str] = {"limit": str(limit)}
        if host_id:
            params["host_id"] = host_id
        if vm_id:
            params["vm_id"] = vm_id
        return self.request("GET", f"/api/v1/monitoring/events?{urllib.parse.urlencode(params)}")

    def list_vcenter_tasks(self, host_id: Optional[str] = None, limit: int = 50) -> Dict[str, Any]:
        params: Dict[str, str] = {"limit": str(limit)}
        if host_id:
            params["host_id"] = host_id
        return self.request("GET", f"/api/v1/monitoring/vcenter-tasks?{urllib.parse.urlencode(params)}")

    def list_alarms(self, host_id: Optional[str] = None) -> Dict[str, Any]:
        q = f"?host_id={urllib.parse.quote(host_id, safe='')}" if host_id else ""
        return self.request("GET", f"/api/v1/monitoring/alarms{q}")

    def query_performance(self, entity_type: str, entity_id: str, range_minutes: int = 60) -> Dict[str, Any]:
        params = urllib.parse.urlencode({
            "entity_type": entity_type,
            "entity_id": entity_id,
            "range_minutes": str(range_minutes),
        })
        return self.request("GET", f"/api/v1/monitoring/performance?{params}")

    def mark_vm_template(self, vm_id: str) -> Dict[str, Any]:
        return self.request("POST", f"/api/v1/vms/{urllib.parse.quote(vm_id, safe='')}/mark-template", {})

    def mark_template_vm(self, vm_id: str) -> Dict[str, Any]:
        return self.request("POST", f"/api/v1/vms/{urllib.parse.quote(vm_id, safe='')}/mark-vm", {})

    def deploy_template(self, vm_id: str, payload: Optional[Dict[str, Any]] = None, **kwargs: Any) -> Dict[str, Any]:
        body: Dict[str, Any] = {**(payload or {}), **kwargs}
        return self.request("POST", f"/api/v1/vms/{urllib.parse.quote(vm_id, safe='')}/deploy-template", body)

    def sync_content_library(self, host_id: Optional[str] = None) -> Dict[str, Any]:
        body: Dict[str, Any] = {"host_id": host_id} if host_id else {}
        return self.request("POST", "/api/v1/content-library/sync", body)

    def get_vm_hardware(self, vm_id: str) -> Dict[str, Any]:
        return self.request("GET", f"/api/v1/vms/{urllib.parse.quote(vm_id, safe='')}/hardware")

    def configure_vm_options(self, vm_id: str, payload: Optional[Dict[str, Any]] = None, **kwargs: Any) -> Dict[str, Any]:
        body: Dict[str, Any] = {**(payload or {}), **kwargs}
        return self.request("PATCH", f"/api/v1/vms/{urllib.parse.quote(vm_id, safe='')}/options", body)

    def set_host_maintenance(self, host_id: str, enabled: bool, **kwargs: Any) -> Dict[str, Any]:
        body: Dict[str, Any] = {**kwargs, "enabled": enabled}
        return self.request("POST", f"/api/v1/hosts/{urllib.parse.quote(host_id, safe='')}/maintenance", body)

    def list_esxi_services(self, host_id: str) -> Dict[str, Any]:
        return self.request("GET", f"/api/v1/hosts/{urllib.parse.quote(host_id, safe='')}/esxi/services")

    def list_esxi_firewall(self, host_id: str) -> Dict[str, Any]:
        return self.request("GET", f"/api/v1/hosts/{urllib.parse.quote(host_id, safe='')}/esxi/firewall")

    def create_backup(self, vm_id: str, policy: str = "on-demand") -> Dict[str, Any]:
        return self.request("POST", "/api/v1/backups", {"vm_id": vm_id, "policy": policy})

    def restore_backup(
        self,
        backup_id: str,
        name: Optional[str] = None,
        host_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {}
        if name:
            body["name"] = name
        if host_id:
            body["host_id"] = host_id
        return self.request("POST", f"/api/v1/backups/{urllib.parse.quote(backup_id, safe='')}/restore", body)

    def relocate_vm(self, vm_id: str, payload: Optional[Dict[str, Any]] = None, **kwargs: Any) -> Dict[str, Any]:
        body: Dict[str, Any] = {**(payload or {}), **kwargs}
        return self.request("POST", f"/api/v1/vms/{urllib.parse.quote(vm_id, safe='')}/relocate", body)

    def get_host_metadata_catalog(self, host_id: str) -> Dict[str, Any]:
        return self.request("GET", f"/api/v1/hosts/{urllib.parse.quote(host_id, safe='')}/metadata-catalog")

    def manage_host_metadata_catalog(self, host_id: str, action: str, **kwargs: Any) -> Dict[str, Any]:
        body = {"action": action, **kwargs}
        return self.request("POST", f"/api/v1/hosts/{urllib.parse.quote(host_id, safe='')}/metadata-catalog", body)

    def get_vm_metadata(self, vm_id: str) -> Dict[str, Any]:
        return self.request("GET", f"/api/v1/vms/{urllib.parse.quote(vm_id, safe='')}/metadata")

    def manage_vm_metadata(self, vm_id: str, action: str, **kwargs: Any) -> Dict[str, Any]:
        body = {"action": action, **kwargs}
        return self.request("POST", f"/api/v1/vms/{urllib.parse.quote(vm_id, safe='')}/metadata", body)

    def create_vm_with_wizard(self, **kwargs: Any) -> Dict[str, Any]:
        return self.request("POST", "/api/v1/vms/wizard", kwargs)

    def upgrade_vm_hardware(self, vm_id: str, version: Optional[str] = None) -> Dict[str, Any]:
        body = {"version": version} if version is not None else {}
        return self.request("POST", f"/api/v1/vms/{urllib.parse.quote(vm_id, safe='')}/upgrade-hardware", body)

    def get_esxi_health(self, host_id: str, esxi_host_ref: Optional[str] = None) -> Dict[str, Any]:
        params = {"esxi_host_ref": esxi_host_ref} if esxi_host_ref else {}
        query = urllib.parse.urlencode(params)
        suffix = f"?{query}" if query else ""
        return self.request("GET", f"/api/v1/hosts/{urllib.parse.quote(host_id, safe='')}/esxi/health{suffix}")

    def get_esxi_logs(
        self,
        host_id: str,
        esxi_host_ref: Optional[str] = None,
        key: Optional[str] = None,
        start: Optional[int] = None,
        lines: Optional[int] = None,
    ) -> Dict[str, Any]:
        params: Dict[str, str] = {}
        if esxi_host_ref is not None:
            params["esxi_host_ref"] = esxi_host_ref
        if key is not None:
            params["key"] = key
        if start is not None:
            params["start"] = str(start)
        if lines is not None:
            params["lines"] = str(lines)
        query = urllib.parse.urlencode(params)
        suffix = f"?{query}" if query else ""
        return self.request("GET", f"/api/v1/hosts/{urllib.parse.quote(host_id, safe='')}/esxi/logs{suffix}")

    def generate_esxi_support_bundle(
        self,
        host_id: str,
        include_default: Optional[bool] = None,
        esxi_host_ref: Optional[str] = None,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {}
        if include_default is not None:
            body["include_default"] = include_default
        if esxi_host_ref is not None:
            body["esxi_host_ref"] = esxi_host_ref
        return self.request("POST", f"/api/v1/hosts/{urllib.parse.quote(host_id, safe='')}/esxi/support-bundle", body)

    def get_vmware_log(self, vm_id: str, tail_bytes: Optional[int] = None) -> Dict[str, Any]:
        query = urllib.parse.urlencode({"tail_bytes": tail_bytes}) if tail_bytes is not None else ""
        suffix = f"?{query}" if query else ""
        return self.request("GET", f"/api/v1/vms/{urllib.parse.quote(vm_id, safe='')}/logs/vmware{suffix}")

    def get_vcenter_resource_pools(self, host_id: str) -> Dict[str, Any]:
        return self.request("GET", f"/api/v1/hosts/{urllib.parse.quote(host_id, safe='')}/vcenter-resource-pools")

    def manage_vcenter_resource_pools(self, host_id: str, action: str, **kwargs: Any) -> Dict[str, Any]:
        body = {"action": action, **kwargs}
        return self.request("POST", f"/api/v1/hosts/{urllib.parse.quote(host_id, safe='')}/vcenter-resource-pools", body)

    def get_vcenter_drs_rules(self, host_id: str) -> Dict[str, Any]:
        return self.request("GET", f"/api/v1/hosts/{urllib.parse.quote(host_id, safe='')}/vcenter-drs-rules")

    def manage_vcenter_drs_rules(self, host_id: str, action: str, **kwargs: Any) -> Dict[str, Any]:
        body = {"action": action, **kwargs}
        return self.request("POST", f"/api/v1/hosts/{urllib.parse.quote(host_id, safe='')}/vcenter-drs-rules", body)

    def get_esxi_networking(self, host_id: str, esxi_host_ref: Optional[str] = None) -> Dict[str, Any]:
        params = {"esxi_host_ref": esxi_host_ref} if esxi_host_ref else {}
        query = urllib.parse.urlencode(params)
        suffix = f"?{query}" if query else ""
        return self.request("GET", f"/api/v1/hosts/{urllib.parse.quote(host_id, safe='')}/esxi/networking{suffix}")

    def manage_esxi_networking(self, host_id: str, action: str, **kwargs: Any) -> Dict[str, Any]:
        body = {"action": action, **kwargs}
        return self.request("POST", f"/api/v1/hosts/{urllib.parse.quote(host_id, safe='')}/esxi/networking", body)

    def relocate_vm_across_vcenters(self, vm_id: str, **kwargs: Any) -> Dict[str, Any]:
        return self.request("POST", f"/api/v1/vms/{urllib.parse.quote(vm_id, safe='')}/cross-vcenter-relocate", kwargs)

    def get_vm_fault_tolerance(self, vm_id: str) -> Dict[str, Any]:
        return self.request("GET", f"/api/v1/vms/{urllib.parse.quote(vm_id, safe='')}/fault-tolerance")

    def manage_vm_fault_tolerance(self, vm_id: str, action: str, **kwargs: Any) -> Dict[str, Any]:
        body = {"action": action, **kwargs}
        return self.request("POST", f"/api/v1/vms/{urllib.parse.quote(vm_id, safe='')}/fault-tolerance", body)

    def get_vcenter_dvs(self, host_id: str) -> Dict[str, Any]:
        return self.request("GET", f"/api/v1/hosts/{urllib.parse.quote(host_id, safe='')}/vcenter-dvs")

    def manage_vcenter_dvs(self, host_id: str, action: str, **kwargs: Any) -> Dict[str, Any]:
        body = {"action": action, **kwargs}
        return self.request("POST", f"/api/v1/hosts/{urllib.parse.quote(host_id, safe='')}/vcenter-dvs", body)

    def get_vcenter_rbac(self, host_id: str) -> Dict[str, Any]:
        return self.request("GET", f"/api/v1/hosts/{urllib.parse.quote(host_id, safe='')}/vcenter-rbac")

    def manage_vcenter_rbac(self, host_id: str, action: str, **kwargs: Any) -> Dict[str, Any]:
        body = {"action": action, **kwargs}
        return self.request("POST", f"/api/v1/hosts/{urllib.parse.quote(host_id, safe='')}/vcenter-rbac", body)

    def get_linked_mode_topology(self, host_id: Optional[str] = None) -> Dict[str, Any]:
        suffix = f"?{urllib.parse.urlencode({'host_id': host_id})}" if host_id else ""
        return self.request("GET", f"/api/v1/vcenter/linked-mode/topology{suffix}")

    def manage_linked_mode(self, action: str, **kwargs: Any) -> Dict[str, Any]:
        body = {"action": action, **kwargs}
        return self.request("POST", "/api/v1/vcenter/linked-mode/actions", body)

    # ---- AI-Native MCP JSON-RPC ----
    def mcp_list_tools(self) -> list[Dict[str, Any]]:
        rpc = self.request("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        return rpc.get("result", {}).get("tools", [])

    def mcp_call(self, tool_name: str, arguments: Optional[Dict[str, Any]] = None) -> Any:
        rpc = self.request("POST", "/mcp", {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments or {}},
        })
        if "error" in rpc:
            raise OpenSphereError(400, rpc["error"]["message"], rpc["error"])
        text = rpc["result"]["content"][0]["text"]
        return json.loads(text)
