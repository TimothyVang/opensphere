#!/usr/bin/env python3
"""OpenSphere Dynamic Inventory Plugin for Ansible (MIT)."""
from __future__ import annotations

import json
import os
import urllib.request


def fetch_inventory(base_url: str, token: str) -> dict:
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}/api/v1/inventory",
        headers={"Accept": "application/json", **({"Authorization": f"Bearer {token}"} if token else {})},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = json.loads(resp.read().decode("utf-8"))

    groups: dict[str, list[str]] = {"opensphere_vms": [], "opensphere_hosts": []}
    hostvars: dict[str, dict] = {}
    for vm in data.get("vms", []):
        name = vm["name"]
        groups["opensphere_vms"].append(name)
        hostvars[name] = {
            "ansible_host": vm.get("ip_address") or name,
            "opensphere_vm_id": vm["id"],
            "opensphere_power_state": vm.get("power_state"),
            "opensphere_vcpus": vm.get("vcpus"),
            "opensphere_memory_mb": vm.get("memory_mb"),
        }
    for host in data.get("hosts", []):
        name = host["name"]
        groups["opensphere_hosts"].append(name)
        hostvars[name] = {
            "ansible_host": host.get("address"),
            "opensphere_host_id": host["id"],
            "opensphere_driver": host.get("driver"),
        }
    return {**{k: {"hosts": v} for k, v in groups.items()}, "_meta": {"hostvars": hostvars}}


if __name__ == "__main__":
    inv = fetch_inventory(os.environ.get("OPENSPHERE_URL", "http://127.0.0.1:8443"), os.environ.get("OPENSPHERE_TOKEN", ""))
    print(json.dumps(inv, indent=2))
