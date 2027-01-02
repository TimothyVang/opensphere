![OpenSphere — Multi-hypervisor control plane](docs/opensphere.svg)

# MCP server and web console for VMware ESXi, vSphere and Proxmox VE

**OpenSphere** is a self-hosted web console and MCP server that lets you or an AI agent manage virtual machines on VMware ESXi, vSphere (vCenter) and Proxmox VE, as well as KVM and Hyper-V. Find a VM, inspect its snapshots or plan a migration without switching between management consoles. Agents get the same role-based permissions as people, and can preview a change before making it.

[Quickstart](#quickstart) · [Try a sample fleet](#try-a-sample-fleet) · [Connect an AI agent](#connect-an-ai-agent) · [Questions](#questions-and-answers) · [Operator reference](docs/OPERATIONS.md) · [API and agents](#api-and-agents) · [Releases](https://github.com/TimothyVang/opensphere/releases)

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

## Connect an ESXi, vCenter or Proxmox host

Keep the server on loopback while evaluating it. Before connecting real infrastructure, configure TLS, review permissions and set `OPENSPHERE_PROTECTED_VMS` for workloads that must not be powered off or migrated. Start with a non-production host. [Review server settings and VM protections →](docs/OPERATIONS.md)

| Platform | Where to start |
| --- | --- |
| VMware vCenter or ESXi | **Fleet → Enroll** → VMware vCenter / ESXi. See [VMware operations](docs/OPERATIONS.md#vmware-operations). |
| Proxmox VE | **Workflows → Proxmox VE endpoints**. Supply an API token reference and sync the inventory. |
| KVM or Hyper-V | **Fleet → Enroll** → KVM / Libvirt or Windows Hyper-V. The drivers use SSH or PowerShell respectively. |
| OpenSphere bare metal | Follow the [host installation and networking guide](docs/BARE-METAL-HOST.md), then enroll the host in **Fleet**. |

Available actions depend on the driver and host capabilities. Live driver execution requires `OPENSPHERE_ENABLE_LIVE_DRIVERS=1`. Leave it off for the demo.

For a one-VM release check on reserved vCenter infrastructure, use the separate [qualification listener](docs/OPERATIONS.md#reserved-vcenter-qualification). Do not enroll the reservation in the ordinary control plane.

## Connect an AI agent

[![OpenSphere MCP server on Glama](https://glama.ai/mcp/servers/TimothyVang/opensphere/badges/score.svg)](https://glama.ai/mcp/servers/TimothyVang/opensphere)

### Try the tools with no server or token

After `npm ci`, let your client start the sample fleet itself over stdio. Replace the path with your clone:

```sh
claude mcp add opensphere-demo -- node --import file:///path/to/opensphere/node_modules/tsx/dist/loader.mjs /path/to/opensphere/apps/server/src/demo.ts --stdio
```

The agent signs in as the sample administrator. The VMs are simulated, live hypervisor drivers are off, and the data is discarded when the client disconnects. Append `--full-tool-list` after `--stdio` if the client needs to discover every tool.

### Connect to a running server

OpenSphere serves MCP over Streamable HTTP at `/mcp`. Clients discover a short list of core VM tools by default. To advertise the full role-filtered catalog, set `OPENSPHERE_MCP_TOOL_PROFILE=full` and restart the server. The setting changes discovery only: authorized clients can still call unlisted tools by name. The running server's `/llms.txt` documents the full catalog.

Start with the sample fleet and a read-only token:

1. Run `npm run demo` and sign in to the printed URL as `auditor`, using the `auditor` password it prints. This account is read-only.
2. Open **More → SSO & PKI** and choose **Mint PAT**. The token is shown once, expires after 90 days and has the role of the account that created it.
3. Add the server to your client, replacing `YOUR_TOKEN`. The demo picks a new port each time, so replace `8443` below with the port it printed. Your normal server uses `8443`.

| Client | Supported | How it connects |
| --- | --- | --- |
| Claude Code | Yes | Directly over HTTP |
| Claude Desktop | Yes, with a bridge | Through [`mcp-remote`](https://github.com/punkpeye/mcp-remote) on your computer |
| ChatGPT | Yes, over public HTTPS | Browser sign-in. See [how](#can-chatgpt-manage-esxi-vsphere-or-proxmox-through-opensphere) |

### Claude Code

```sh
claude mcp add --transport http opensphere http://127.0.0.1:8443/mcp --header "Authorization: Bearer YOUR_TOKEN"
claude mcp get opensphere
```

The second command should report `Connected`. Then ask: *"List the powered-on VMs in OpenSphere."*

### Claude Desktop

Custom connectors run from Anthropic's cloud, so they cannot normally reach a server on your own machine or private network. Use a local bridge instead. Open **Settings → Developer → Edit Config**, add this entry and restart Claude Desktop:

```json
{
  "mcpServers": {
    "opensphere": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "http://127.0.0.1:8443/mcp", "--header", "Authorization:${AUTH_HEADER}"],
      "env": { "AUTH_HEADER": "Bearer YOUR_TOKEN" }
    }
  }
}
```

Leave no space after `Authorization:`. Claude Desktop on Windows does not escape spaces in `args`.

To let an agent make changes, mint a token as `operator` instead. Ask it to use `dry_run` first and show you the plan. The [agent guide](skills/opensphere/SKILL.md) covers safe operation and OAuth client credentials.

## Questions and answers

### How do I let an AI agent manage ESXi or vSphere?

Run OpenSphere, enroll the vCenter or standalone ESXi host under **Fleet → Enroll**, then [connect your agent](#connect-an-ai-agent). The server signs in with `OPENSPHERE_ESXI_USER` and `OPENSPHERE_ESXI_PASSWORD`, so the agent does not need the VMware password. Real hosts are contacted only when `OPENSPHERE_ENABLE_LIVE_DRIVERS=1`. See [VMware operations](docs/OPERATIONS.md#vmware-operations).

### How do I let an AI agent manage Proxmox?

Create a Proxmox VE API token and put its secret in an environment variable on the OpenSphere server whose name starts with `PVE_`, such as `PVE_TOKEN`. Add the endpoint under **Workflows → Proxmox VE endpoints** with `env:PVE_TOKEN` as the secret reference, then [connect your agent](#connect-an-ai-agent). It can list VMs and LXC containers, control power, manage snapshots and change CPU or memory. Live drivers must be enabled here too.

### Can one MCP server manage both vSphere and Proxmox?

Yes. Enrolled vCenter, ESXi, Proxmox VE, KVM and Hyper-V hosts share one inventory and one set of MCP tools. Available actions still depend on the platform.

### Can ChatGPT manage ESXi, vSphere or Proxmox through OpenSphere?

Yes, if ChatGPT can reach your server over public HTTPS. Set `OPENSPHERE_ISSUER` to that address, such as `https://opensphere.example.com`, then add `https://opensphere.example.com/mcp` as a custom MCP server in ChatGPT and choose OAuth. ChatGPT opens an OpenSphere sign-in page. Sign in there and choose **Look only** or **Look and change VMs**. ChatGPT never receives your password or administrator rights.

The sign-in was tested with the official MCP client library, not yet from ChatGPT itself. To keep OpenSphere private, use OpenAI models in its own assistant instead: add an OpenAI API key under **AI & MCP**.

### What stops an agent from breaking something?

- **Roles:** a read-only token cannot see or call tools that change anything.
- **Dry runs:** every tool that makes changes, except the one that opens a VM console, accepts `dry_run` and returns a plan without acting.
- **Protected VMs:** names in `OPENSPHERE_PROTECTED_VMS` cannot be powered off, migrated, deleted or reverted.
- **Mission Control approval:** plans for several VMs wait for an administrator, who must enter their password again to approve.
- **Audit log:** actions are recorded in a tamper-evident log.

An agent with an `operator` token can skip the dry run and act on single VMs without Mission Control, so keep your client's approval prompts on.

### Has it been tested on real hypervisors?

Partly. Mission Control's inspect, snapshot, restore, shutdown and start steps have been run on a real Proxmox VE 9.3 install. Snapshot, shutdown and start have been run on real KVM guests through OpenSphere's own host driver. Hyper-V on Windows 11 Pro has been run end to end with an existing test VM: start, stop, snapshot, restore, clone and delete. ESXi 8.0.3 has been run the same way, creating a VM included, as a standalone host installed inside a VM rather than on its own server. Earlier builds have been run against a real vCenter 8.0.2 managing one ESXi 8.0.3 server, using throwaway VMs: create, snapshot, move between datastores, OVA backup, delete and restore. The current build has not been re-run there. Moving a VM between ESXi hosts, Fault Tolerance and migration between vCenters have not been run on real servers. The automated tests use simulated APIs. Try your own versions on a non-production host first, and [report what you find](https://github.com/TimothyVang/opensphere/issues/new).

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
