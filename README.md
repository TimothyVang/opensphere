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

## Connect an ESXi, vCenter or Proxmox host

Keep the server on loopback while evaluating it. Before connecting real infrastructure, configure TLS, review permissions and set `OPENSPHERE_PROTECTED_VMS` for workloads that must not be powered off or migrated. Start with a non-production host. [Review server settings and VM protections →](docs/OPERATIONS.md)

| Platform | Where to start |
| --- | --- |
| VMware vCenter or ESXi | **Fleet → Enroll** → VMware vCenter / ESXi. See [VMware operations](docs/OPERATIONS.md#vmware-operations). |
| Proxmox VE | **Workflows → Proxmox VE endpoints**. Supply an API token reference and sync the inventory. |
| KVM or Hyper-V | **Fleet → Enroll** → KVM / Libvirt or Windows Hyper-V. The drivers use SSH or PowerShell respectively. |
| OpenSphere bare metal | Follow the [host installation and networking guide](docs/BARE-METAL-HOST.md), then enroll the host in **Fleet**. |

Available actions depend on the driver and host capabilities. Live driver execution requires `OPENSPHERE_ENABLE_LIVE_DRIVERS=1`. Leave it off for the demo.

## Connect an AI agent

OpenSphere serves MCP over Streamable HTTP at `/mcp`. Start with the sample fleet and a read-only token:

1. Sign in to the console as `auditor`, using the password printed when that database was created. This account is read-only.
2. Open **More → SSO & PKI** and choose **Mint PAT**. The token is shown once, expires after 90 days and has the role of the account that created it.
3. Add the server to your client, replacing `YOUR_TOKEN`.

| Client | Supported | How it connects |
| --- | --- | --- |
| Claude Code | Yes | Directly over HTTP |
| Claude Desktop | Yes, with a bridge | Through [`mcp-remote`](https://github.com/punkpeye/mcp-remote) on your computer |
| ChatGPT | Not yet | See [why](#can-chatgpt-manage-esxi-vsphere-or-proxmox-through-opensphere) |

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

Not as a ChatGPT connector today. ChatGPT needs either a server without authentication or a browser-based OAuth sign-in, and it [cannot send an API token](https://developers.openai.com/apps-sdk/build/auth). OpenSphere always requires authentication and does not yet offer that sign-in page. Do not remove authentication to work around this. You can use OpenAI models in OpenSphere's own assistant by adding an OpenAI API key under **AI & MCP**.

### What stops an agent from breaking something?

- **Roles:** a read-only token cannot see or call tools that change anything.
- **Dry runs:** every tool that makes changes, except the one that opens a VM console, accepts `dry_run` and returns a plan without acting.
- **Protected VMs:** names in `OPENSPHERE_PROTECTED_VMS` cannot be powered off, migrated, deleted or reverted.
- **Audit log:** actions are recorded in a tamper-evident log.

An agent with an `operator` token can skip the dry run, so keep your client's approval prompts on.

### Has it been tested on real hypervisors?

The automated tests use simulated vCenter, ESXi and Proxmox VE APIs, not real hosts. Try your own versions on a non-production host first, and [report what you find](https://github.com/TimothyVang/opensphere/issues/new).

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
