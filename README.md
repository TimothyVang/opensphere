![OpenSphere — Multi-hypervisor control plane](docs/opensphere.svg)

**OpenSphere** is a self-hosted web console for managing virtual machines across VMware vCenter and ESXi, Proxmox VE, KVM and Hyper-V. Find a VM, inspect its snapshots or plan a migration without switching between management consoles.

[Quickstart](#quickstart) · [Try a sample fleet](#try-a-sample-fleet) · [Operator reference](docs/OPERATIONS.md) · [API and agents](#api-and-agents) · [Releases](https://github.com/TimothyVang/opensphere/releases)

[![Fleet view showing an Ubuntu VM, its resource usage and the current snapshot](docs/fleet.png)](docs/fleet.png)

*Fleet view with simulated workloads. A normal installation starts with no hosts or VMs.*

## Quickstart

Install [Node.js 24 LTS](https://nodejs.org/en/download) and npm. This is a [source release](https://github.com/TimothyVang/opensphere/releases/latest); no installer is required.

```sh
git clone https://github.com/TimothyVang/opensphere.git
cd opensphere
npm ci
npm run build
npm start
```

Open **[http://127.0.0.1:8443](http://127.0.0.1:8443)** and sign in as `admin`. The server prints the generated credentials **once** when it creates the database. Save them securely. Subsequent starts reuse the database under `data/`.

## Try a sample fleet

To explore the screenshot above without connecting a hypervisor, stop the server with `Ctrl+C` and run this from the repository root. It uses a separate database for test fixtures.

```sh
OPENSPHERE_DATA_DIR=./data/demo OPENSPHERE_TEST_FIXTURES=1 OPENSPHERE_ENABLE_LIVE_DRIVERS=0 npm start
```

<details>
<summary>Windows PowerShell</summary>

```powershell
cmd /c "set OPENSPHERE_DATA_DIR=./data/demo&&set OPENSPHERE_TEST_FIXTURES=1&&set OPENSPHERE_ENABLE_LIVE_DRIVERS=0&&npm start"
```

</details>

Sign in with the **demo database's** credentials. In **Fleet**, choose `ubuntu-app-01` and look for `clean-baseline` under **Snapshot Tree**. Stop the demo and run `npm start` to return to your original inventory.

## Connect a host

Keep the server on loopback while evaluating it. Before connecting real infrastructure, configure TLS, review permissions and set `OPENSPHERE_PROTECTED_VMS` for workloads that must not be powered off or migrated. Start with a non-production host. [Review server settings and VM protections →](docs/OPERATIONS.md)

| Platform | Where to start |
| --- | --- |
| VMware vCenter or ESXi | **Fleet → Enroll** → VMware vCenter / ESXi. See [VMware operations](docs/OPERATIONS.md#vmware-operations). |
| Proxmox VE | **Workflows → Proxmox VE endpoints**. Supply an API token reference and sync the inventory. |
| KVM or Hyper-V | **Fleet → Enroll** → KVM / Libvirt or Windows Hyper-V. The drivers use SSH or PowerShell respectively. |
| OpenSphere bare metal | Follow the [host installation and networking guide](docs/BARE-METAL-HOST.md), then enroll the host in **Fleet**. |

Available actions depend on the driver and host capabilities. Live driver execution requires `OPENSPHERE_ENABLE_LIVE_DRIVERS=1`. Leave it off for the demo.

## API and agents

With the server running, start with a read-only request:

```sh
curl http://127.0.0.1:8443/healthz
```

- **REST:** Browse the [local OpenAPI schema](http://127.0.0.1:8443/api/v1/openapi.json), or use the [TypeScript](packages/sdk-ts/), [Python](packages/sdk-py/) or [CLI](packages/cli/) clients.
- **MCP and A2A:** Follow the [client setup guide](skills/opensphere/SKILL.md) to authenticate and list VMs. Review the [protocol reference](docs/AGENT-PROTOCOLS.md) for tool permissions, dry runs and asynchronous tasks.

## Development

The [React console](apps/web/) and [TypeScript server](apps/server/) build together. The [browser console SDK](packages/console-sdk/) handles remote display traffic. Desktop and host appliance builds have separate prerequisites.

Run `npm run typecheck` and `npm test` before submitting changes. The appliance lab scripts require dedicated disposable machines. For [bug reports](https://github.com/TimothyVang/opensphere/issues/new), include the version, host driver and steps to reproduce. Remove credentials and private infrastructure details from logs and screenshots.

## License

[MIT](LICENSE)
