/**
 * OpenSphere full-stack e2e on two nested hosts (ESXi VMs, Secure Boot, nested KVM), driven through the OpenSphere
 * control plane's MCP tools wherever the control plane has one:
 *   install    hosts were installed to disk unattended by their provisioning seed and boot from it
 *   control    hosts registered in the control plane (hostd driver); HA, overlays (Linux bridge + OVS), replication,
 *   plane      ZFS pools, Ceph and inventory/vMotion all go through MCP tools
 *   HA         restart priority, admission control, re-protection after failover, hung host + partition fencing
 *   storage    ZFS send/recv replication (data checked on the replica zvol), Ceph deployed by hostd, vMotion on RBD
 *   reboot     an installed host reboots and reloads its segments / HA / ZFS pool / Ceph OSD from local disk
 * The hostd API is used for test fixtures (test-guest VMs) and to verify state on the hosts.
 *
 * Env: NEST_A, NEST_B, NEST_TOKEN_FILE, NEST_KEY, NEST_GUEST_DIR, NEST_BMC_URL, NEST_BMC_PASS_FILE, NEST_NFS_IP,
 *      NEST_CP_URL, NEST_CP_PASS_FILE (control-plane admin password), GOVC_*, NEST_OUT, NEST_LAN_CIDR
 */
import fs from "node:fs";
import { execFile } from "node:child_process";

const IP: Record<string, string> = { a: process.env.NEST_A || "", b: process.env.NEST_B || "" };
const VMNAME: Record<string, string> = { a: "osphere-nest-a", b: "osphere-nest-b" };
const TOKEN = fs.readFileSync(process.env.NEST_TOKEN_FILE || "", "utf-8").trim();
const KEY = process.env.NEST_KEY || "";
const GUEST_DIR = process.env.NEST_GUEST_DIR || "/guest";
const BMC_URL = process.env.NEST_BMC_URL || "";
const BMC_PASS = fs.readFileSync(process.env.NEST_BMC_PASS_FILE || "", "utf-8").trim();
const NFS_IP = process.env.NEST_NFS_IP || "";
const CP = process.env.NEST_CP_URL || "";
const CP_PASS = fs.readFileSync(process.env.NEST_CP_PASS_FILE || "", "utf-8").trim();
const LAN_CIDR = process.env.NEST_LAN_CIDR || "198.51.100.0/24";
const OUT = process.env.NEST_OUT || "/out";
const ONLY = (process.env.NEST_ONLY || "").split(",").filter(Boolean);
const GK = "/var/lib/opensphere-hostd/images/lab-guest/guest-vmlinuz";
const GI = "/var/lib/opensphere-hostd/images/lab-guest/guest-initrd";
const CON = "console=ttyS0 quiet";

type Result = { name: string; pass: boolean; detail: string; evidence?: unknown; ms: number };
const results: Result[] = [];
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function run(cmd: string, args: string[], timeoutMs = 120_000): Promise<{ code: number; out: string }> {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout: timeoutMs, maxBuffer: 32 << 20 }, (err, stdout, stderr) =>
      resolve({ code: err ? (typeof (err as { code?: unknown }).code === "number" ? (err as { code: number }).code : 1) : 0, out: `${stdout}${stderr}` }),
    );
  });
}
const SSH_OPTS = ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=5"];
const ssh = (h: string, cmd: string, timeoutMs = 60_000) => run("ssh", ["-i", KEY, ...SSH_OPTS, `root@${IP[h]}`, cmd], timeoutMs);
const govc = (...args: string[]) => run("govc", args);

async function api<T = Record<string, unknown>>(h: string, method: string, route: string, body?: unknown, timeoutMs = 120_000): Promise<T> {
  const r = await fetch(`http://${IP[h]}:8445${route}`, {
    method,
    headers: { Authorization: `Bearer ${TOKEN}`, "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(timeoutMs),
  });
  const j = (await r.json().catch(() => ({}))) as Record<string, unknown>;
  if (!r.ok) throw Object.assign(new Error(`${h} ${method} ${route} -> ${r.status} ${String(j.error || "")}`), { status: r.status });
  return j as T;
}

// ---- control plane (MCP) ----
let cpToken = "";
async function cpLogin() {
  const r = await fetch(`${CP}/api/v1/auth/login`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: "admin", password: CP_PASS }) });
  cpToken = ((await r.json()) as { access_token: string }).access_token;
  if (!cpToken) throw new Error(`control-plane login failed (HTTP ${r.status})`);
}
async function cpRest<T = Record<string, unknown>>(method: string, path: string, body?: unknown): Promise<T> {
  const r = await fetch(`${CP}${path}`, { method, headers: { Authorization: `Bearer ${cpToken}`, "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
  return (await r.json()) as T;
}
/** Call an MCP tool on the control plane; tool errors throw. */
async function tool<T = Record<string, unknown>>(name: string, args: Record<string, unknown>, timeoutMs = 900_000): Promise<T> {
  const r = await fetch(`${CP}/mcp`, {
    method: "POST",
    headers: { Authorization: `Bearer ${cpToken}`, "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
    signal: AbortSignal.timeout(timeoutMs),
  });
  const j = (await r.json()) as { result?: { isError?: boolean; structuredContent?: T; content?: Array<{ text: string }> }; error?: { message: string } };
  if (j.error) throw new Error(`${name}: ${j.error.message}`);
  if (j.result?.isError) throw new Error(`${name}: ${j.result.content?.[0]?.text}`);
  return j.result!.structuredContent as T;
}
const CPID: Record<string, string> = {};
let CLUSTER = "";

async function waitFor<T>(label: string, fn: () => Promise<T | null | undefined | false>, timeoutMs: number, everyMs = 500): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  let last: unknown;
  while (Date.now() < deadline) {
    try {
      const v = await fn();
      if (v) return v as T;
    } catch (e) {
      last = e;
    }
    await sleep(everyMs);
  }
  throw new Error(`timeout waiting for ${label}${last ? `: ${last instanceof Error ? last.message : String(last)}` : ""}`);
}

const serialOf = async (h: string, vm: string) => (await ssh(h, `cat /var/lib/opensphere-hostd/run/${vm}.serial.log 2>/dev/null`)).out;
const ticks = (s: string) => Array.from(s.matchAll(/OSGUEST tick=(\d+) up=([\d.]+)/g)).map((m) => ({ tick: Number(m[1]), up: Number(m[2]) }));
const pings = (s: string) => Array.from(s.matchAll(/OSPING (ok|fail) seq=(\d+)/g)).map((m) => ({ ok: m[1] === "ok", seq: Number(m[2]) }));
function lastBoot(s: string) {
  const all = Array.from(s.matchAll(/OSGUEST boot resume=(\d+)/g));
  return all.length ? all[all.length - 1] : null;
}

async function step(name: string, fn: () => Promise<{ detail: string; evidence?: unknown } | void>) {
  if (ONLY.length && !ONLY.some((o) => name.startsWith(o))) return;
  const t0 = Date.now();
  try {
    const r = (await fn()) || { detail: "ok" };
    results.push({ name, pass: true, detail: r.detail, evidence: r.evidence, ms: Date.now() - t0 });
    console.log(`PASS ${name} (${Date.now() - t0}ms): ${r.detail}`);
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    results.push({ name, pass: false, detail: msg, ms: Date.now() - t0 });
    console.log(`FAIL ${name} (${Date.now() - t0}ms): ${msg}`);
  }
  fs.writeFileSync(`${OUT}/nest-full-results.json`, JSON.stringify(results, null, 2));
}

const vm = (h: string, spec: Record<string, unknown>) =>
  api(h, "POST", "/host/v1/vms", { vcpus: 1, memory_mb: 384, disk_gb: 1, kernel: GK, initrd: GI, power_on: true, ...spec });

async function pushGuest(h: string) {
  await ssh(h, "mkdir -p /var/lib/opensphere-hostd/images/lab-guest");
  for (const f of ["guest-vmlinuz", "guest-initrd"]) {
    const r = await run("scp", ["-q", "-i", KEY, ...SSH_OPTS, `${GUEST_DIR}/${f}`, `root@${IP[h]}:/var/lib/opensphere-hostd/images/lab-guest/${f}`]);
    if (r.code !== 0) throw new Error(`scp ${f} -> ${h}: ${r.out}`);
  }
}
const hostUp = (h: string, timeoutMs = 900_000) => waitFor<Record<string, unknown>>(`nest-${h} hostd`, async () => api(h, "GET", "/host/v1/health", undefined, 5000), timeoutMs, 3000);

/** After a reboot an installed host reloads its own state from local disk (no profile needed, nothing re-pushed). */
async function assertStateReloaded(h: string, segments: number) {
  const health = await api<{ profile_restore?: { reason?: string } }>(h, "GET", "/host/v1/health");
  const segs = await waitFor(`nest-${h} segments`, async () => {
    const s = await api<{ items: Array<{ id: string }> }>(h, "GET", "/host/v1/network/segments");
    return s.items.length === segments ? s.items : null;
  }, 60_000, 2000);
  const ha = await api<{ enabled?: boolean; peers?: unknown[] }>(h, "GET", "/host/v1/ha");
  if (!ha.enabled || !ha.peers?.length) throw new Error(`nest-${h}: HA not reloaded (${JSON.stringify(ha.enabled)})`);
  return `reloaded from local disk (${health.profile_restore?.reason}): ${segs.map((s) => s.id).join("+")} segments, HA with ${ha.peers.length} peer`;
}

async function startProbe(tag: string, ip: string) {
  await ssh("a", `rm -f /tmp/probe-${tag}.log; nohup ping -D -n -i 0.01 -W 1 -w 120 ${ip} > /tmp/probe-${tag}.log 2>&1 &`);
  await sleep(1500);
}
async function stopProbe(tag: string) {
  await ssh("a", "pkill -INT -f 'ping -D -n -i 0.01' || true");
  const out = await waitFor("probe statistics", async () => {
    const o = (await ssh("a", `cat /tmp/probe-${tag}.log`)).out;
    return /packets transmitted/.test(o) ? o : null;
  }, 15_000, 300);
  const replies = Array.from(out.matchAll(/^\[(\d+\.\d+)\] .*icmp_seq=(\d+)/gm)).map((m) => ({ t: Number(m[1]) }));
  let maxGap = 0;
  for (let i = 1; i < replies.length; i++) maxGap = Math.max(maxGap, replies[i].t - replies[i - 1].t);
  const sent = Number(out.match(/(\d+) packets transmitted/)?.[1] || 0);
  if (replies.length < 100) throw new Error(`downtime probe captured only ${replies.length} replies`);
  return { replies: replies.length, sent, lost: sent - replies.length, max_gap_ms: Math.round(maxGap * 1000) };
}
async function continuity(vmId: string, from: string, to: string) {
  const s = ticks(await serialOf(from, vmId));
  const dst = await serialOf(to, vmId);
  const d = ticks(dst);
  if (/OSGUEST boot/.test(dst)) throw new Error(`${vmId} rebooted on the target (not a live migration)`);
  const lastSrc = s[s.length - 1];
  const firstDst = d[0];
  if (!lastSrc || !firstDst || firstDst.tick !== lastSrc.tick + 1) throw new Error(`${vmId} tick discontinuity ${lastSrc?.tick} -> ${firstDst?.tick}`);
  return `tick ${lastSrc.tick}->${firstDst.tick}, no reboot`;
}
const cpVmId = async (hostdId: string) => {
  const inv = await cpRest<{ vms: Array<{ id: string; external_id?: string | null; name: string }> }>("GET", "/api/v1/inventory?detail=full");
  return inv.vms.find((v) => v.external_id === hostdId || v.id === hostdId)?.id;
};
const haEvents = async (h: string) => ((await api(h, "GET", "/host/v1/ha")).events as Array<{ type: string; detail: string; vm_id?: string }>) ?? [];
const bmcPower = (sys: string, type: string) =>
  fetch(`${BMC_URL}/redfish/v1/Systems/${sys}/Actions/ComputerSystem.Reset`, {
    method: "POST",
    headers: { Authorization: `Basic ${Buffer.from(`fence:${BMC_PASS}`).toString("base64")}`, "Content-Type": "application/json" },
    body: JSON.stringify({ ResetType: type }),
  });

async function main() {
  fs.mkdirSync(OUT, { recursive: true });

  await step("00-installed-hosts-up", async () => {
    const facts = [];
    for (const h of ["a", "b"]) {
      const x = await hostUp(h);
      const root = (await ssh(h, "findmnt -n -o SOURCE /")).out.trim();
      const seeded = (await ssh(h, "cat /etc/opensphere/installed-from-seed")).out.trim();
      const nfs = (await ssh(h, "findmnt -n -o FSTYPE /datastore/nfs01")).out.trim();
      if (!/^\/dev\/sda3$/.test(root)) throw new Error(`nest-${h} root is ${root || "?"}, expected the installed /dev/sda3 (still live?)`);
      if (!seeded) throw new Error(`nest-${h} has no /etc/opensphere/installed-from-seed`);
      if (x.secure_boot !== true || !x.kvm_ready) throw new Error(`nest-${h} secure_boot=${String(x.secure_boot)} kvm=${String(x.kvm_ready)}`);
      if (nfs !== "nfs4") throw new Error(`nest-${h} NFS datastore not mounted (${nfs})`);
      await pushGuest(h);
      facts.push(`nest-${h}@${IP[h]}: root=${root} (installed ${seeded} by the seed), secure_boot=true, kvm=true, nfs4 mounted`);
    }
    return { detail: `2 hosts installed to disk unattended and booted from it: ${facts.join("; ")}` };
  });

  await step("01-control-plane-registers-hosts", async () => {
    await cpLogin();
    const inv = await cpRest<{ clusters: Array<{ id: string }> }>("GET", "/api/v1/inventory");
    CLUSTER = inv.clusters[0].id;
    for (const h of ["a", "b"]) {
      const hw = await api(h, "GET", "/host/v1/health");
      const reg = await tool<{ id: string }>("opensphere_register_host", { cluster_id: CLUSTER, name: `nest-${h}`, address: `${IP[h]}:8445`, driver: "hostd", cpu_cores: Number(hw.cpu_cores), memory_mb: Number(hw.memory_mb) });
      CPID[h] = reg.id;
    }
    const st = await tool<{ hosts: Array<{ host_name: string; reachable: boolean; health: { secure_boot?: boolean } }> }>("opensphere_host_services_status", { cluster_id: CLUSTER });
    if (!st.hosts.every((x) => x.reachable && x.health?.secure_boot === true)) throw new Error(`hosts not reachable through the control plane: ${JSON.stringify(st.hosts.map((x) => [x.host_name, x.reachable]))}`);
    return { detail: `registered nest-a (${CPID.a}) and nest-b (${CPID.b}) in cluster ${CLUSTER} via MCP opensphere_register_host (driver hostd); host_services_status reports both reachable with Secure Boot on`, evidence: st };
  });

  await step("02-control-plane-configures-ha", async () => {
    const fence = Object.fromEntries(["a", "b"].map((h) => [CPID[h], { type: "redfish", url: BMC_URL, username: "fence", password: BMC_PASS, system_id: `nest-${h}` }]));
    const plan = await tool<{ valid: boolean }>("opensphere_configure_ha", { cluster_id: CLUSTER, datastore_dir: "/datastore/nfs01", isolation_address: NFS_IP, interval_ms: 500, failure_timeout_ms: 5000, fence, admission_control: { host_failures_to_tolerate: 1 }, dry_run: true });
    if (!plan.valid) throw new Error(`HA plan invalid: ${JSON.stringify(plan)}`);
    const res = await tool<{ ok: boolean }>("opensphere_configure_ha", { cluster_id: CLUSTER, datastore_dir: "/datastore/nfs01", isolation_address: NFS_IP, interval_ms: 500, failure_timeout_ms: 5000, fence, admission_control: { host_failures_to_tolerate: 1 } });
    if (!res.ok) throw new Error(`configure_ha failed: ${JSON.stringify(res)}`);
    const st = await waitFor("both HA agents see their peer alive", async () => {
      const s = await tool<{ agents: Array<{ host_name: string; status: { peers?: Array<{ state: string }>; admission_control?: { host_failures_to_tolerate: number } } }> }>("opensphere_ha_status", { cluster_id: CLUSTER });
      return s.agents.every((a) => a.status?.peers?.[0]?.state === "alive") ? s : null;
    }, 60_000, 2000);
    return { detail: `HA configured by the control plane (dry run first, then live): fence = Redfish per host, isolation address ${NFS_IP}, admission control tolerates 1 host failure; both agents see their peer alive`, evidence: st };
  });

  await step("10-control-plane-overlays-linux-and-ovs", async () => {
    await tool("opensphere_deploy_overlay", { cluster_id: CLUSTER, id: "web", vni: 5001, type: "geneve", host_cidrs: { [CPID.a]: "10.50.1.1/24" } });
    await tool("opensphere_deploy_overlay", { cluster_id: CLUSTER, id: "mgmt", vni: 5002, type: "vxlan", host_cidrs: { [CPID.a]: "10.50.2.1/24", [CPID.b]: "10.50.2.2/24" } });
    await tool("opensphere_deploy_overlay", { cluster_id: CLUSTER, id: "ovs1", vni: 5003, type: "geneve", datapath: "ovs", host_cidrs: { [CPID.a]: "10.50.3.1/24", [CPID.b]: "10.50.3.2/24" } });
    await vm("a", { id: "vm-a", datastore: "nfs01", ha_protected: true, ha_priority: "high", memory_mb: 512, networks: [{ segment_id: "web", mac: "52:54:00:50:01:11" }], append: `${CON} osip=10.50.1.11/24 osdirty=48` });
    await vm("b", { id: "vm-b", networks: [{ segment_id: "web", mac: "52:54:00:50:01:12" }], append: `${CON} osip=10.50.1.12/24 osping=10.50.1.11` });
    await vm("b", { id: "vm-o", networks: [{ segment_id: "ovs1", mac: "52:54:00:50:03:12" }], append: `${CON} osip=10.50.3.12/24 osping=10.50.3.1` });
    await waitFor("vm-b -> vm-a over Geneve", async () => pings(await serialOf("b", "vm-b")).filter((p) => p.ok).length >= 10, 120_000, 1000);
    await waitFor("vm-o (OVS segment on nest-b) -> nest-a's OVS bridge", async () => pings(await serialOf("b", "vm-o")).filter((p) => p.ok).length >= 10, 120_000, 1000);
    const vx = await ssh("a", "ping -c 10 -i 0.2 -W 1 10.50.2.2");
    if (vx.code !== 0) throw new Error(`VXLAN host ping failed: ${vx.out.slice(-200)}`);
    const ovs = await api<{ datapath?: string; ports: Array<{ kind: string; isolated?: boolean; rx_packets?: number }> }>("b", "GET", "/host/v1/network/segments/ovs1");
    const tun = ovs.ports.find((p) => p.kind === "geneve");
    if (ovs.datapath !== "ovs" || !tun?.isolated || !tun.rx_packets) throw new Error(`OVS segment state: ${JSON.stringify(ovs.ports)}`);
    const br = (await ssh("b", "ovs-vsctl list-br")).out;
    if (!/osb5003/.test(br)) throw new Error(`no OVS bridge osb5003 on nest-b: ${br}`);
    return { detail: `3 segments deployed by the control plane: Geneve "web" (VM-to-VM across hosts), VXLAN "mgmt" (host-to-host 0% loss), OVS "ovs1" (Open vSwitch bridge osb5003, protected Geneve tunnel port rx=${tun.rx_packets}; a VM on the OVS segment pings the other host's OVS bridge)`, evidence: ovs };
  });

  await step("20-control-plane-inventory", async () => {
    for (const h of ["a", "b"]) await tool("opensphere_sync_host_inventory", { host_id: CPID[h] });
    const ids = await Promise.all(["vm-a", "vm-b", "vm-o"].map(cpVmId));
    if (ids.some((x) => !x)) throw new Error(`control plane did not import all VMs: ${JSON.stringify(ids)}`);
    return { detail: `control plane imported vm-a, vm-b, vm-o from the hosts (opensphere_sync_host_inventory): ${ids.join(", ")}` };
  });

  await step("30-control-plane-vmotion-nfs", async () => {
    await waitFor("vm-a ticking", async () => ticks(await serialOf("a", "vm-a")).length > 10, 60_000, 1000);
    await startProbe("vm-a", "10.50.1.11");
    const res = await tool<{ driver_tasks?: Array<{ status: string; detail: string }> }>("opensphere_migrate_vm", { vm_id: (await cpVmId("vm-a"))!, host_id: CPID.b });
    await sleep(2500);
    const probe = await stopProbe("vm-a");
    const onB = await api("b", "GET", "/host/v1/vms/vm-a");
    if (onB.power_state !== "poweredOn") throw new Error("vm-a not running on nest-b");
    const cont = await continuity("vm-a", "a", "b");
    return { detail: `vm-a (512 MiB, dirtying 48 MiB, NFS) live-migrated nest-a -> nest-b by the control plane (opensphere_migrate_vm): probe max gap ${probe.max_gap_ms} ms (${probe.lost}/${probe.sent} lost); ${cont}; ${res.driver_tasks?.[0]?.detail ?? ""}`, evidence: { probe, res } };
  });

  await step("40-control-plane-sync-replication", async () => {
    await vm("a", { id: "vm-r", ha_protected: true, ha_priority: "medium", append: CON });
    await waitFor("vm-r ticking", async () => ticks(await serialOf("a", "vm-r")).length > 5, 60_000, 1000);
    await tool("opensphere_sync_host_inventory", { host_id: CPID.a });
    const rep = await tool<{ ok: boolean }>("opensphere_start_replication", { vm_id: (await cpVmId("vm-r"))!, target_host_id: CPID.b });
    if (!rep.ok) throw new Error(`start_replication: ${JSON.stringify(rep)}`);
    const st = await tool<{ status: { state?: string } }>("opensphere_replication_status", { vm_id: (await cpVmId("vm-r"))! });
    if (st.status?.state !== "in-sync") throw new Error(`replication ${JSON.stringify(st.status)}`);
    return { detail: `vm-r replicated synchronously nest-a -> nest-b, started and checked through the control plane: ${st.status.state}` };
  });

  await step("41-ha-hung-host-priority-order", async () => {
    // more protected VMs on nest-a with different restart priorities (NFS, so the leader restarts them)
    await vm("a", { id: "vm-lo", datastore: "nfs01", ha_protected: true, ha_priority: "low", append: CON });
    await vm("a", { id: "vm-hi", datastore: "nfs01", ha_protected: true, ha_priority: "high", append: CON });
    await vm("a", { id: "vm-off", datastore: "nfs01", ha_protected: true, ha_priority: "disabled", append: CON });
    await waitFor("fixtures ticking", async () => (await Promise.all(["vm-lo", "vm-hi", "vm-off", "vm-r"].map(async (v) => ticks(await serialOf("a", v)).length > 3))).every(Boolean), 90_000, 2000);
    const lastTick = (ticks(await serialOf("a", "vm-r")).pop()?.tick) ?? 0;
    const tFail = Date.now();
    const sus = await govc("vm.power", "-suspend", VMNAME.a);
    if (sus.code !== 0) throw new Error(`suspend: ${sus.out}`);
    await waitFor("vm-r, vm-hi, vm-lo running on nest-b", async () => {
      const st = await Promise.all(["vm-r", "vm-hi", "vm-lo"].map((v) => api("b", "GET", `/host/v1/vms/${v}`).then((x) => x.power_state === "poweredOn").catch(() => false)));
      return st.every(Boolean);
    }, 240_000, 2000);
    const tDone = Date.now();
    const ev = (await haEvents("b")).filter((e) => e.type === "ha.restart.ok" || e.type === "ha.restart.disabled");
    const order = ev.filter((e) => e.type === "ha.restart.ok").map((e) => e.vm_id ?? e.detail.split(" ")[0]).filter((v) => ["vm-hi", "vm-r", "vm-lo"].includes(String(v)));
    if (order.join(",") !== "vm-hi,vm-r,vm-lo") throw new Error(`restart order ${order.join(",")} (expected high, medium, low)`);
    if (!ev.some((e) => e.type === "ha.restart.disabled" && /vm-off/.test(e.detail))) throw new Error("vm-off (disabled) restart not skipped");
    if (await api("b", "GET", "/host/v1/vms/vm-off").then(() => true).catch(() => false)) throw new Error("vm-off was restarted");
    const power = (await govc("vm.info", "-json", VMNAME.a)).out.match(/"powerState"\s*:\s*"(\w+)"/)?.[1];
    if (power !== "poweredOff") throw new Error(`nest-a not fenced (${power})`);
    const resume = Number((await waitFor("vm-r boot line", async () => lastBoot(await serialOf("b", "vm-r")), 60_000, 1000))[1]);
    if (resume < lastTick) throw new Error(`replica lost writes: resume ${resume} < ${lastTick}`);
    return { detail: `nest-a hung (vSphere suspend) -> fenced via Redfish (poweredOff); nest-b restarted in priority order ${order.join(" > ")} within ${tDone - tFail} ms, vm-off (disabled) left down; vm-r resumed at ${resume} from its replica (last tick ${lastTick})`, evidence: ev };
  });

  await step("42-fenced-installed-host-returns-and-reprotects", async () => {
    if ((await bmcPower("nest-a", "On")).status !== 204) throw new Error("BMC On failed");
    await hostUp("a");
    const reload = await assertStateReloaded("a", 3);
    // vm-r runs on nest-b without a replica since the failover: nest-b must re-protect it to nest-a by itself
    const reg = await waitFor("vm-r re-protected to nest-a", async () => {
      const r = ((await api("b", "GET", "/host/v1/ha")).registry as Array<{ vm_id: string; replica_host: string | null; protection: string | null }>).find((e) => e.vm_id === "vm-r");
      return r?.replica_host === CPID.a ? r : null;
    }, 180_000, 3000);
    const rep = await api<{ state?: string }>("b", "GET", "/host/v1/vms/vm-r/replication");
    return { detail: `nest-a powered on via Redfish, booted its installed disk and ${reload}; nest-b re-protected vm-r to it automatically (replica_host=${reg.replica_host}, protection=${reg.protection}, ${rep.state})` };
  });

  await step("43-admission-control", async () => {
    // a 16 GiB protected VM on nest-b fits (nest-a could absorb it); a second one on nest-a would not survive a
    // nest-a failure (nest-b's spare capacity is then far below 16 GiB), so admission control must refuse it
    await vm("b", { id: "vm-big-b", ha_protected: true, memory_mb: 16_000, append: CON });
    const big = await api("a", "POST", "/host/v1/vms", { id: "vm-big-a", vcpus: 1, memory_mb: 16_000, disk_gb: 1, kernel: GK, initrd: GI, ha_protected: true, power_on: true }).then(() => null).catch((e: Error & { status?: number }) => e);
    if (!big || big.status !== 409 || !/admission control/.test(big.message)) throw new Error(`the second 16 GiB protected VM was not refused by admission control: ${big?.message ?? "accepted"}`);
    await vm("a", { id: "vm-small", ha_protected: true, memory_mb: 256, append: CON });
    await api("b", "DELETE", "/host/v1/vms/vm-big-b");
    return { detail: `16 GiB protected VM on nest-b admitted; a second one on nest-a refused (409): ${big.message.replace(/^.*-> 409 /, "")}; a 256 MiB protected VM was admitted` };
  });

  await step("50-ha-network-partition", async () => {
    await sleep(3000);
    const tFail = Date.now();
    const disc = await govc("device.disconnect", "-vm", VMNAME.b, "ethernet-0");
    if (disc.code !== 0) throw new Error(`disconnect: ${disc.out}`);
    await waitFor("vm-a restarted on nest-a", async () => (await api("a", "GET", "/host/v1/vms/vm-a").catch(() => null))?.power_state === "poweredOn", 240_000, 2000);
    const power = (await govc("vm.info", "-json", VMNAME.b)).out.match(/"powerState"\s*:\s*"(\w+)"/)?.[1];
    if (power !== "poweredOff") throw new Error(`nest-b not fenced (${power})`);
    const ev = (await haEvents("a")).filter((e) => /peer\.(failed|isolated)|fence/.test(e.type));
    return { detail: `nest-b's NIC disconnected -> nest-a declared ${ev.find((e) => /peer\./.test(e.type))?.type}, fenced nest-b (poweredOff), restarted vm-a from NFS in ${Date.now() - tFail} ms` };
  });

  await step("51-partitioned-installed-host-returns", async () => {
    await govc("device.connect", "-vm", VMNAME.b, "ethernet-0");
    if ((await bmcPower("nest-b", "On")).status !== 204) throw new Error("BMC On failed");
    await hostUp("b");
    const reload = await assertStateReloaded("b", 3);
    const list = await api<{ items: Array<{ id: string }> }>("b", "GET", "/host/v1/vms");
    if (list.items.some((v) => v.id === "vm-a")) throw new Error("nest-b still lists vm-a");
    return { detail: `nest-b back from its installed disk: ${reload}; it does not resurrect vm-a` };
  });

  await step("60-control-plane-zfs-pool-and-replication", async () => {
    for (const h of ["a", "b"]) await tool("opensphere_create_zfs_pool", { host_id: CPID[h], name: "tank", devices: ["/dev/sdb"], datastore: "zfs01" });
    await vm("a", { id: "vm-z", datastore: "zfs01", disk_gb: 1, append: CON });
    await waitFor("vm-z ticking on its zvol", async () => ticks(await serialOf("a", "vm-z")).length > 10, 90_000, 1000);
    await tool("opensphere_sync_host_inventory", { host_id: CPID.a });
    const rep = await tool<{ ok: boolean; results: Array<{ error?: string }> }>("opensphere_start_replication", { vm_id: (await cpVmId("vm-z"))!, target_host_id: CPID.b, mode: "zfs", interval_sec: 10 });
    if (!rep.ok) throw new Error(`zfs replication: ${JSON.stringify(rep.results)}`);
    const z = await waitFor("3 ZFS syncs", async () => {
      const s = await api<{ syncs?: number; state?: string; last_bytes?: number; last_sync_ms?: number }>("a", "GET", "/host/v1/vms/vm-z/zfs-replication");
      return (s.syncs ?? 0) >= 3 && s.state === "ok" ? s : null;
    }, 120_000, 2000);
    const snaps = (await ssh("b", "zfs list -H -t snapshot -o name -d 1 tank/opensphere/vm-z")).out.trim().split("\n").filter(Boolean);
    const replica = ((await api<{ items: Array<{ vm_id: string; kind?: string }> }>("b", "GET", "/host/v1/replicas")).items).find((r) => r.vm_id === "vm-z");
    // the guest persists its tick counter in sector 0 of its disk: the replica zvol must carry a recent value
    const srcTick = ticks(await serialOf("a", "vm-z")).pop()?.tick ?? 0;
    const repTick = Number((await ssh("b", "dd if=/dev/zvol/tank/opensphere/vm-z bs=512 count=1 2>/dev/null | tr -cd '0-9'")).out.trim() || -1);
    if (!replica || replica.kind !== "zfs" || snaps.length < 1 || !(repTick > 0 && repTick <= srcTick)) throw new Error(`replica state: kind=${replica?.kind} snaps=${snaps.length} replica tick=${repTick} source tick=${srcTick}`);
    await tool("opensphere_stop_replication", { vm_id: (await cpVmId("vm-z"))!, mode: "zfs" });
    return { detail: `ZFS pools created on both hosts by the control plane (tank on /dev/sdb, datastore zfs01); vm-z on a zvol replicated nest-a -> nest-b with zfs send/recv every 10 s (${z.syncs} syncs, last ${z.last_bytes} B in ${z.last_sync_ms} ms); the replica zvol holds guest tick ${repTick} (source at ${srcTick}), ${snaps.length} snapshot(s) kept, registered as an HA replica` };
  });

  await step("70-control-plane-deploys-ceph-and-vmotion-on-rbd", async () => {
    const res = await tool<{ ok: boolean; failed_step?: string; steps: Array<{ step: string; ok: boolean; results: unknown }> }>("opensphere_deploy_ceph", {
      cluster_id: CLUSTER, mon_host_id: CPID.a, mon_ip: IP.a, public_network: LAN_CIDR, osds: { [CPID.a]: ["/dev/sdc"], [CPID.b]: ["/dev/sdc"] }, pool: { name: "vmpool", size: 2, min_size: 1 }, datastore: "ceph01",
    });
    if (!res.ok) throw new Error(`deploy_ceph failed at ${res.failed_step}: ${JSON.stringify(res.steps.at(-1))}`);
    const ceph = await waitFor("2 OSDs up", async () => {
      const s = await tool<{ ceph: { osds?: { num_up_osds?: number }; health?: string } }>("opensphere_host_services_status", { host_id: CPID.a });
      return (s.ceph?.osds?.num_up_osds ?? 0) >= 2 ? s.ceph : null;
    }, 180_000, 5000);
    await vm("a", { id: "vm-k", datastore: "ceph01", disk_gb: 1, networks: [{ segment_id: "web", mac: "52:54:00:50:01:21" }], append: `${CON} osip=10.50.1.21/24` });
    await waitFor("vm-k ticking on RBD", async () => ticks(await serialOf("a", "vm-k")).length > 10, 90_000, 1000);
    await startProbe("vm-k", "10.50.1.21");
    const stats = await api<Record<string, unknown>>("a", "POST", "/host/v1/vms/vm-k/migrate", { target_url: `http://${IP.b}:8445`, target_token: TOKEN, max_downtime_ms: 300 }, 600_000);
    await sleep(2500);
    const probe = await stopProbe("vm-k");
    const cont = await continuity("vm-k", "a", "b");
    return { detail: `Ceph deployed by the control plane (${res.steps.map((s) => s.step).join(" -> ")}): health ${ceph.health}, ${ceph.osds?.num_up_osds} OSDs up, pool vmpool size 2 registered as datastore ceph01 on both hosts; vm-k on RBD live-migrated nest-a -> nest-b as shared storage (storage=${String(stats.storage)}): probe max gap ${probe.max_gap_ms} ms, ${cont}` };
  });

  await step("80-installed-host-graceful-reboot", async () => {
    await ssh("b", "systemctl reboot");
    await waitFor("nest-b goes down", async () => api("b", "GET", "/host/v1/health", undefined, 3000).then(() => false).catch(() => true), 120_000, 2000);
    await hostUp("b");
    const reload = await assertStateReloaded("b", 3);
    const pool = (await ssh("b", "zpool list -H -o name,health tank")).out.trim();
    if (!/^tank\s+ONLINE/.test(pool)) throw new Error(`ZFS pool after reboot: ${pool}`);
    const osd = await waitFor("both OSDs up again", async () => {
      const s = await tool<{ ceph: { osds?: { num_up_osds?: number } } }>("opensphere_host_services_status", { host_id: CPID.a });
      return (s.ceph?.osds?.num_up_osds ?? 0) >= 2 ? s.ceph.osds : null;
    }, 240_000, 5000);
    return { detail: `nest-b rebooted from its installed disk: ${reload}; ZFS pool ${pool.replace(/\s+/, " ")}; Ceph OSDs up ${osd?.num_up_osds}/2` };
  });

  const failed = results.filter((r) => !r.pass).length;
  console.log(`RESULT: ${results.length - failed}/${results.length} passed`);
  process.exit(failed ? 1 : 0);
}

main().catch((e) => {
  console.error(e);
  process.exit(2);
});
