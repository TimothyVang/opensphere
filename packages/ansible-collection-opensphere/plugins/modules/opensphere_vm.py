#!/usr/bin/env python3
"""OpenSphere VM Lifecycle Ansible Module (`opensphere.virtualization.opensphere_vm`, MIT)."""
from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from typing import Any

DOCUMENTATION = r"""
---
module: opensphere_vm
short_description: Manage virtual machine lifecycle in OpenSphere
version_added: "1.0.0"
description:
  - Create, power on, power off, or delete virtual machines via the OpenSphere REST API.
  - Supports check mode (dry-run planning) and idempotent state checks.
options:
  base_url:
    description: Base URL of the OpenSphere control plane (for example https://opensphere.local:8443).
    required: true
    type: str
  token:
    description: Bearer access token or Personal API Token for OpenSphere authentication.
    required: false
    type: str
    default: ""
  state:
    description: Desired VM state.
    choices: ["present", "absent", "poweredOn", "poweredOff"]
    default: present
    type: str
  vm_id:
    description: Existing VM identifier (required for absent/poweredOn/poweredOff unless name matches an existing VM).
    required: false
    type: str
  name:
    description: VM display name (required when creating a VM with state=present).
    required: false
    type: str
  host_id:
    description: Target host identifier when creating a VM.
    required: false
    type: str
  datastore_id:
    description: Target datastore identifier when creating a VM.
    required: false
    type: str
  network_id:
    description: Target network identifier when creating a VM.
    required: false
    type: str
  vcpus:
    description: Number of virtual CPUs.
    type: int
    default: 2
  memory_mb:
    description: Memory allocation in MiB.
    type: int
    default: 4096
  disk_gb:
    description: Primary disk size in GiB.
    type: int
    default: 40
  guest_os:
    description: Guest OS label.
    type: str
    default: Ubuntu 24.04 LTS (64-bit)
  validate_certs:
    description: Verify TLS certificates when connecting over HTTPS.
    type: bool
    default: true
  timeout:
    description: HTTP request timeout in seconds.
    type: int
    default: 30
author:
  - OpenSphere Contributors
"""

EXAMPLES = r"""
- name: Ensure application VM exists
  opensphere.virtualization.opensphere_vm:
    base_url: https://opensphere.lab.local:8443
    token: "{{ opensphere_token }}"
    name: web-01
    host_id: host-01
    datastore_id: ds-nvme-01
    network_id: net-prod
    vcpus: 4
    memory_mb: 8192
    disk_gb: 60
    state: present

- name: Power on existing VM
  opensphere.virtualization.opensphere_vm:
    base_url: https://opensphere.lab.local:8443
    token: "{{ opensphere_token }}"
    vm_id: vm-101
    state: poweredOn
"""

RETURN = r"""
changed:
  description: Whether the VM state was changed (or would change in check mode).
  type: bool
  returned: always
result:
  description: API response payload or check-mode plan.
  type: dict
  returned: always
"""

AnsibleModule: Any = None
try:
    from ansible.module_utils.basic import AnsibleModule as _AnsibleModule
    AnsibleModule = _AnsibleModule
except ImportError:
    pass


def _build_ssl_context(validate_certs: bool) -> ssl.SSLContext | None:
    if validate_certs:
        return None
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _api_request(
    url: str,
    method: str,
    headers: dict[str, str],
    payload: dict[str, Any] | None = None,
    timeout: int = 30,
    validate_certs: bool = True,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, method=method, data=data, headers=headers)
    ctx = _build_ssl_context(validate_certs)
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        raw = resp.read().decode("utf-8")
        body = json.loads(raw) if raw.strip() else {}
        return resp.status, body


def _find_existing_vm(
    base_url: str,
    headers: dict[str, str],
    vm_id: str | None,
    name: str | None,
    timeout: int,
    validate_certs: bool,
) -> dict[str, Any] | None:
    base = base_url.rstrip("/")
    if vm_id:
        try:
            _, vm = _api_request(f"{base}/api/v1/vms/{vm_id}", "GET", headers, timeout=timeout, validate_certs=validate_certs)
            return vm
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            raise
    if name:
        _, listing = _api_request(f"{base}/api/v1/vms", "GET", headers, timeout=timeout, validate_certs=validate_certs)
        for item in listing.get("items", []):
            if item.get("name") == name:
                return item
    return None


def manage_vm(
    base_url: str,
    token: str,
    params: dict[str, Any],
    check_mode: bool = False,
) -> dict[str, Any]:
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    base = base_url.rstrip("/")
    state = params.get("state", "present")
    vm_id = params.get("vm_id")
    name = params.get("name")
    timeout = int(params.get("timeout", 30))
    validate_certs = bool(params.get("validate_certs", True))

    existing = _find_existing_vm(base, headers, vm_id, name, timeout, validate_certs)
    resolved_id = (existing or {}).get("id") or vm_id

    if state == "absent":
        if not existing:
            return {"changed": False, "result": {"status": "absent", "vm_id": resolved_id}}
        if check_mode:
            return {"changed": True, "result": {"check_mode": True, "action": "delete", "vm_id": resolved_id}}
        _, body = _api_request(f"{base}/api/v1/vms/{resolved_id}", "DELETE", headers, timeout=timeout, validate_certs=validate_certs)
        return {"changed": True, "result": body}

    if state in ("poweredOn", "poweredOff"):
        if not resolved_id:
            raise ValueError(f"vm_id or existing VM name is required for state={state}")
        if existing and existing.get("power_state") == state:
            return {"changed": False, "result": existing}
        action = "on" if state == "poweredOn" else "off"
        if check_mode:
            return {"changed": True, "result": {"check_mode": True, "action": f"power_{action}", "vm_id": resolved_id}}
        _, body = _api_request(
            f"{base}/api/v1/vms/{resolved_id}/power",
            "POST",
            headers,
            payload={"action": action},
            timeout=timeout,
            validate_certs=validate_certs,
        )
        return {"changed": True, "result": body}

    # state == "present"
    if existing:
        return {"changed": False, "result": existing}

    missing = [k for k in ("name", "host_id") if not params.get(k)]
    if missing:
        raise ValueError(f"Missing required parameters for VM creation: {', '.join(missing)}")

    payload: dict[str, Any] = {
        "name": params["name"],
        "host_id": params["host_id"],
        "vcpus": int(params.get("vcpus", 2)),
        "memory_mb": int(params.get("memory_mb", 4096)),
        "disk_gb": int(params.get("disk_gb", 40)),
        "guest_os": params.get("guest_os", "Ubuntu 24.04 LTS (64-bit)"),
    }
    if params.get("datastore_id"):
        payload["datastore_id"] = params["datastore_id"]
    if params.get("network_id"):
        payload["network_id"] = params["network_id"]

    if check_mode:
        return {"changed": True, "result": {"check_mode": True, "action": "create", "spec": payload}}

    _, body = _api_request(
        f"{base}/api/v1/vms",
        "POST",
        headers,
        payload=payload,
        timeout=timeout,
        validate_certs=validate_certs,
    )
    return {"changed": True, "result": body}


def main() -> None:
    if AnsibleModule is None:
        raise RuntimeError("ansible.module_utils.basic.AnsibleModule is required to execute opensphere_vm as an Ansible module")

    argument_spec = dict(
        base_url=dict(type="str", required=True),
        token=dict(type="str", required=False, default="", no_log=True),
        state=dict(type="str", choices=["present", "absent", "poweredOn", "poweredOff"], default="present"),
        vm_id=dict(type="str", required=False, default=None),
        name=dict(type="str", required=False, default=None),
        host_id=dict(type="str", required=False, default=None),
        datastore_id=dict(type="str", required=False, default=None),
        network_id=dict(type="str", required=False, default=None),
        vcpus=dict(type="int", required=False, default=2),
        memory_mb=dict(type="int", required=False, default=4096),
        disk_gb=dict(type="int", required=False, default=40),
        guest_os=dict(type="str", required=False, default="Ubuntu 24.04 LTS (64-bit)"),
        validate_certs=dict(type="bool", required=False, default=True),
        timeout=dict(type="int", required=False, default=30),
    )

    module = AnsibleModule(argument_spec=argument_spec, supports_check_mode=True)
    try:
        outcome = manage_vm(
            base_url=module.params["base_url"],
            token=module.params["token"],
            params=module.params,
            check_mode=module.check_mode,
        )
        module.exit_json(**outcome)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace") if exc.fp else str(exc)
        module.fail_json(msg=f"OpenSphere API HTTP {exc.code}: {detail}")
    except (urllib.error.URLError, ValueError, KeyError, RuntimeError) as exc:
        module.fail_json(msg=str(exc))


if __name__ == "__main__":
    main()
