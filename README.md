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

After `npm ci` and `npm run build`, run this from the repository root. You can leave your normal OpenSphere server running.

```sh
npm run demo
```

Open the printed loopback URL and sign in as `admin` with the generated demo password. In **Fleet**, follow **Practice a snapshot rollback** on `ubuntu-app-01`: take a snapshot, shut down the simulated VM, then revert to `clean-baseline`. Check that the VM returns to **Running** and the baseline is **Current**, with your new snapshot still in the tree.

The demo uses a fresh temporary database with live hypervisor drivers and browser automation disabled. No guest OS boots. `Ctrl+C` stops the server and discards your changes.

## Manage several VMs with Mission Control

Run `npm run demo`, sign in as the demo administrator and open **Mission Control**. Select the sample VMs, choose **Inspect inventory**, submit and approve. Approving asks for the demo administrator's password again, so an agent or script using your browser session cannot approve its own plan. Each VM reports its own inventory findings. To try a rolling job, select two powered-on sample VMs, choose guest execution and use `["hostname"]` with concurrency 1. This is a simulator, not a guest OS.

With an assistant provider configured, try: *Check every VM for health issues. Propose a snapshot named before-update on ubuntu-app-01 and k8s-worker-01. Wait for my review.* Inspect the exact targets and steps before approval. See [operator controls and limits](docs/OPERATIONS.md#mission-control).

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
