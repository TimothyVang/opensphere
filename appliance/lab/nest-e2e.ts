/**
 * OpenSphere two-host e2e on real (nested) hypervisor hosts: two VMs on a VMware ESXi server, each booted from the
 * OpenSphere ISO with a provisioning seed, talking over a real vSwitch. Unlike the container lab (e2e.ts), every
 * host here is a full machine with its own kernel, nested KVM, DHCP address and NFS client, and every failure is
 * injected at the hypervisor below it:
 *   - hung host      -> vSphere suspends the VM (CPU + RAM frozen, NIC gone silent)
 *   - partition      -> vSphere disconnects the VM's NIC
 *   - fencing        -> hostd's fence agent calls a Redfish BMC whose backend powers the VM off through vSphere
 *
 * Env: NEST_A, NEST_B (host IPs), NEST_TOKEN_FILE (hostd token), NEST_KEY (root SSH key), NEST_GUEST_DIR
 *      (x86_64 test guest: guest-vmlinuz, guest-initrd), NEST_BMC_URL, NEST_BMC_PASS_FILE, NEST_NFS_IP,
 *      GOVC_* (vSphere), NEST_VM_A/NEST_VM_B (VM names), NEST_OUT (results dir)
 */
import fs from "node:fs";
import { execFile } from "node:child_process";

const IP: Record<string, string> = { a: process.env.NEST_A || "", b: process.env.NEST_B || "" };
const VMNAME: Record<string, string> = { a: process.env.NEST_VM_A || "osphere-nest-a", b: process.env.NEST_VM_B || "osphere-nest-b" };
const TOKEN = fs.readFileSync(process.env.NEST_TOKEN_FILE || "", "utf-8").trim();
const KEY = process.env.NEST_KEY || "";
const GUEST_DIR = process.env.NEST_GUEST_DIR || "/guest";
const BMC_URL = process.env.NEST_BMC_URL || "";
const BMC_PASS = fs.readFileSync(process.env.NEST_BMC_PASS_FILE || "", "utf-8").trim();
const NFS_IP = process.env.NEST_NFS_IP || "";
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
  if (!r.ok) throw new Error(`${h} ${method} ${route} -> ${r.status} ${String(j.error || "")}`);
  return j as T;
}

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
  fs.writeFileSync(`${OUT}/nest-e2e-results.json`, JSON.stringify(results, null, 2));
}

const vm = (h: string, spec: Record<string, unknown>) =>
  api(h, "POST", "/host/v1/vms", { vcpus: 1, memory_mb: 384, disk_gb: 1, kernel: GK, initrd: GI, power_on: true, ...spec });

const haConfig = (self: string) => ({
  cluster_id: "osnest",
  host_id: `nest-${self}`,
  datastore_dir: "/datastore/nfs01",
  interval_ms: 500,
  failure_timeout_ms: 5000,
  isolation_address: NFS_IP, // the storage server: reachable only through the host's single physical NIC
  isolation_response: "poweroff",
  peers: Object.keys(IP)
    .filter((h) => h !== self)
    .map((h) => ({ host_id: `nest-${h}`, url: `http://${IP[h]}:8445`, fence: { type: "redfish", url: BMC_URL, username: "fence", password: BMC_PASS, system_id: `nest-${h}` } })),
});

/** The cluster's overlay segments, as the control plane pushes them to each host (and again when a host rejoins:
 *  a live-booted host comes back stateless, like an ESXi Auto Deploy host). */
const SEGMENTS = (h: string) => [
  { id: "web", vni: 5001, type: "geneve", peers: Object.values(IP), host_cidr: h === "a" ? "10.50.1.1/24" : undefined },
  { id: "mgmt", vni: 5002, type: "vxlan", peers: Object.values(IP), host_cidr: h === "a" ? "10.50.2.1/24" : "10.50.2.2/24" },
];
async function pushSegments(h: string, only?: string) {
  for (const s of SEGMENTS(h)) if (!only || s.id === only) await api(h, "POST", "/host/v1/network/segments", s);
}

/** A rebooted live host must have restored its segments and HA config from its datastore profile by itself. */
async function assertProfileRestored(h: string): Promise<string> {
  const health = await api<{ profile_restore?: { restored: boolean; segments: number; ha: boolean; reason?: string } }>(h, "GET", "/host/v1/health");
  const pr = health.profile_restore;
  if (!pr?.restored || !pr.ha || pr.segments !== SEGMENTS(h).length) throw new Error(`nest-${h} did not restore its host profile: ${JSON.stringify(pr)}`);
  const segs = await api<{ items: Array<{ id: string }> }>(h, "GET", "/host/v1/network/segments");
  const ha = await api<{ enabled?: boolean; peers?: unknown[] }>(h, "GET", "/host/v1/ha");
  if (segs.items.length !== SEGMENTS(h).length || !ha.enabled || !ha.peers?.length) throw new Error(`nest-${h} profile incomplete: segments=${segs.items.length} ha=${JSON.stringify(ha.enabled)}`);
  return `${segs.items.map((s) => s.id).join("+")} segments, HA with ${ha.peers.length} peer`;
}

/** Copy the x86_64 test guest onto a host (live hosts keep it in RAM, so again after every reboot). */
async function pushGuest(h: string) {
  await ssh(h, "mkdir -p /var/lib/opensphere-hostd/images/lab-guest");
  for (const f of ["guest-vmlinuz", "guest-initrd"]) {
    const r = await run("scp", ["-q", "-i", KEY, ...SSH_OPTS, `${GUEST_DIR}/${f}`, `root@${IP[h]}:/var/lib/opensphere-hostd/images/lab-guest/${f}`]);
    if (r.code !== 0) throw new Error(`scp ${f} -> ${h}: ${r.out}`);
  }
}

async function hostUp(h: string, timeoutMs = 600_000): Promise<Record<string, unknown>> {
  return waitFor(`nest-${h} hostd`, async () => api(h, "GET", "/host/v1/health", undefined, 5000), timeoutMs, 3000);
}

/** External downtime probe: 10 ms ICMP stream from host A's overlay bridge; downtime = longest reply gap. */
async function startProbe(tag: string, ip: string) {
  await ssh("a", `rm -f /tmp/probe-${tag}.log; nohup ping -D -n -i 0.01 -W 1 -w 90 ${ip} > /tmp/probe-${tag}.log 2>&1 &`);
  await sleep(1500);
}
async function stopProbe(tag: string) {
  await ssh("a", "pkill -INT -f 'ping -D -n -i 0.01' || true");
  const out = await waitFor("probe statistics", async () => {
    const o = (await ssh("a", `cat /tmp/probe-${tag}.log`)).out;
    return /packets transmitted/.test(o) ? o : null;
  }, 15_000, 300);
  const replies = Array.from(out.matchAll(/^\[(\d+\.\d+)\] .*icmp_seq=(\d+)/gm)).map((m) => ({ t: Number(m[1]), seq: Number(m[2]) }));
  let maxGap = 0;
  for (let i = 1; i < replies.length; i++) maxGap = Math.max(maxGap, replies[i].t - replies[i - 1].t);
  const sent = Number(out.match(/(\d+) packets transmitted/)?.[1] || 0);
  if (replies.length < 100) throw new Error(`downtime probe captured only ${replies.length} replies: ${out.slice(0, 200)}`);
  return { replies: replies.length, sent, lost: sent - replies.length, max_gap_ms: Math.round(maxGap * 1000) };
}

async function migrateAndVerify(vmId: string, from: string, to: string, extra: Record<string, unknown>, probeIp: string) {
  await waitFor(`${vmId} ticking on ${from}`, async () => ticks(await serialOf(from, vmId)).length > 10, 60_000, 1000);
  await startProbe(vmId, probeIp);
  const stats = await api(from, "POST", `/host/v1/vms/${vmId}/migrate`, { target_url: `http://${IP[to]}:8445`, target_token: TOKEN, max_downtime_ms: 300, ...extra }, 600_000);
  await sleep(2500);
  const probe = await stopProbe(vmId);
  const s = ticks(await serialOf(from, vmId));
  const dstSerial = await serialOf(to, vmId);
  const d = ticks(dstSerial);
  const onTarget = await api(to, "GET", `/host/v1/vms/${vmId}`);
  const goneFromSource = await api(from, "GET", `/host/v1/vms/${vmId}`).then(() => false).catch(() => true);
  if (onTarget.power_state !== "poweredOn") throw new Error(`target state ${String(onTarget.power_state)}`);
  if (!goneFromSource) throw new Error("VM still registered on source");
  if (/OSGUEST boot/.test(dstSerial)) throw new Error("guest rebooted on target (not a live migration)");
  const lastSrc = s[s.length - 1];
  const firstDst = d[0];
  if (!lastSrc || !firstDst) throw new Error("missing serial ticks");
  if (firstDst.tick !== lastSrc.tick + 1) throw new Error(`tick discontinuity ${lastSrc.tick} -> ${firstDst.tick}`);
  return { stats: stats as Record<string, number | string>, probe, lastSrc, firstDst };
}

async function main() {
  fs.mkdirSync(OUT, { recursive: true });

  await step("00-hosts-up", async () => {
    const health = [await hostUp("a"), await hostUp("b")];
    for (const h of ["a", "b"]) await pushGuest(h);
    const facts = [];
    for (const [i, h] of ["a", "b"].entries()) {
      const x = health[i];
      const mnt = (await ssh(h, `findmnt -n -o SOURCE,FSTYPE,OPTIONS /datastore/nfs01`)).out.trim();
      if (!x.kvm_ready) throw new Error(`nest-${h}: KVM not ready (nested virtualization off?)`);
      if (x.secure_boot !== true) throw new Error(`nest-${h}: UEFI Secure Boot not enforced (secure_boot=${String(x.secure_boot)})`);
      if (!/nfs4/.test(mnt)) throw new Error(`nest-${h}: NFS datastore not mounted by opensphere-datastores (${mnt || "none"})`);
      facts.push(`${String(x.host_id)}@${IP[h]} ${String(x.cpu_model)} kvm=${String(x.kvm_ready)} secure_boot=${String(x.secure_boot)} nfs=${mnt.split(" ")[0]}`);
    }
    for (const h of ["a", "b"]) await api(h, "PUT", "/host/v1/ha", haConfig(h));
    return { detail: `2 nested hosts up from the ISO + seed (no manual config): ${facts.join("; ")}; HA enabled`, evidence: health };
  });

  await step("10-geneve-overlay-vm-to-vm", async () => {
    for (const h of ["a", "b"]) await pushSegments(h, "web");
    await vm("a", { id: "vm-a", datastore: "nfs01", ha_protected: true, memory_mb: 512, networks: [{ segment_id: "web", mac: "52:54:00:50:01:11" }], append: `${CON} osip=10.50.1.11/24 osdirty=48` });
    await vm("b", { id: "vm-b", networks: [{ segment_id: "web", mac: "52:54:00:50:01:12" }], append: `${CON} osip=10.50.1.12/24 osping=10.50.1.11` });
    await waitFor("vm-b -> vm-a pings across hosts", async () => pings(await serialOf("b", "vm-b")).filter((p) => p.ok).length >= 10, 120_000, 1000);
    const st = await api<{ ports: Array<Record<string, unknown>> }>("b", "GET", "/host/v1/network/segments/web");
    const tun = st.ports.filter((p) => p.kind === "geneve");
    const ctr = (await ssh("b", `ip -s -j link show ${String(tun[0]?.ifname ?? "")}`)).out;
    const stats = (JSON.parse(ctr || "[{}]")[0] as { stats64?: { rx: { packets: number }; tx: { packets: number } } }).stats64;
    if (!stats || stats.rx.packets === 0 || stats.tx.packets === 0) throw new Error(`no traffic on geneve device: ${ctr.slice(0, 200)}`);
    return {
      detail: `vm-b (nest-b) pings vm-a (nest-a) over Geneve VNI 5001 across the ESXi vSwitch; tunnel ${String(tun[0]?.ifname)} on nest-b rx=${stats.rx.packets} tx=${stats.tx.packets} packets`,
      evidence: { ports: st.ports, stats },
    };
  });

  await step("11-vxlan-host-to-host", async () => {
    for (const h of ["a", "b"]) await pushSegments(h, "mgmt");
    const p = await ssh("a", "ping -c 10 -i 0.2 -W 1 10.50.2.2");
    if (p.code !== 0) throw new Error(`vxlan ping failed: ${p.out.slice(-200)}`);
    const st = await api<{ vtep_fdb: Array<{ mac: string; dst?: string }>; local_ip?: string }>("a", "GET", "/host/v1/network/segments/mgmt");
    return { detail: `nest-a -> nest-b bridge over VXLAN VNI 5002 (VTEP auto-detected from DHCP address): ${p.out.match(/\d+% packet loss/)?.[0]}; ${st.vtep_fdb.filter((e) => e.dst).length} FDB entries`, evidence: st };
  });

  await step("30-vmotion-shared-nfs", async () => {
    const r = await migrateAndVerify("vm-a", "a", "b", {}, "10.50.1.11");
    const st = r.stats;
    return {
      detail: `vm-a (512 MiB, guest dirtying 48 MiB, disk on NFS) nest-a -> nest-b: probe max reply gap ${r.probe.max_gap_ms} ms (${r.probe.lost}/${r.probe.sent} lost at 10 ms spacing); QEMU downtime ${st.qemu_downtime_ms} ms, end-to-end ${st.end_to_end_ms} ms, ${(Number(st.ram_transferred_bytes) / 1048576).toFixed(0)} MiB RAM in ${st.ram_dirty_sync_count} passes; guest tick ${r.lastSrc.tick}->${r.firstDst.tick}, no reboot`,
      evidence: r,
    };
  });

  await step("31-vmotion-nonshared-storage", async () => {
    await vm("b", { id: "vm-c", networks: [{ segment_id: "web", mac: "52:54:00:50:01:13" }], append: `${CON} osip=10.50.1.13/24 osdirty=32` });
    const r = await migrateAndVerify("vm-c", "b", "a", { storage: "copy" }, "10.50.1.13");
    const left = await ssh("b", "test -e /var/lib/opensphere-hostd/disks/vm-c.qcow2");
    if (left.code === 0) throw new Error("source disk not cleaned up");
    const st = r.stats;
    return {
      detail: `vm-c (local disk) nest-b -> nest-a with NBD block mirror: ${(Number(st.disk_bytes_mirrored) / 1048576).toFixed(0)} MiB mirrored in ${st.disk_mirror_ms} ms; probe max gap ${r.probe.max_gap_ms} ms (${r.probe.lost}/${r.probe.sent} lost); end-to-end ${st.end_to_end_ms} ms; tick ${r.lastSrc.tick}->${r.firstDst.tick}, no reboot`,
      evidence: r,
    };
  });

  await step("40-sync-replication", async () => {
    await vm("a", { id: "vm-r", ha_protected: true, append: CON });
    await waitFor("vm-r ticking", async () => ticks(await serialOf("a", "vm-r")).length > 5, 60_000, 1000);
    const rep = await api("a", "POST", "/host/v1/vms/vm-r/replication", { target_url: `http://${IP.b}:8445`, target_token: TOKEN });
    await sleep(3000);
    const st = await api("a", "GET", "/host/v1/vms/vm-r/replication");
    if (st.state !== "in-sync") throw new Error(`replication state ${String(st.state)}`);
    return { detail: `vm-r disk mirrored synchronously nest-a -> nest-b via ${String(rep.nbd)}; initial sync ${String(rep.initial_sync_ms)} ms; ${String(st.state)}`, evidence: st };
  });

  await step("41-ha-hung-host-fence-restart", async () => {
    const before = ticks(await serialOf("a", "vm-r"));
    const lastTick = before[before.length - 1]?.tick ?? 0;
    const tFail = Date.now();
    const sus = await govc("vm.power", "-suspend", VMNAME.a);
    if (sus.code !== 0) throw new Error(`vSphere suspend failed: ${sus.out}`);
    const restarted = await waitFor("vm-r restarted on nest-b", async () => {
      const v = await api("b", "GET", "/host/v1/vms/vm-r").catch(() => null);
      return v && v.power_state === "poweredOn" ? v : null;
    }, 180_000, 1000);
    const tRestart = Date.now();
    const resume = Number((await waitFor("vm-r boot line on nest-b", async () => lastBoot(await serialOf("b", "vm-r")), 60_000, 1000))[1]);
    const power = (await govc("vm.info", "-json", VMNAME.a)).out.match(/"powerState"\s*:\s*"(\w+)"/)?.[1];
    const audit = await (await fetch(`${BMC_URL}/lab/audit`)).json();
    const ev = ((await api("b", "GET", "/host/v1/ha")).events as Array<{ type: string; detail: string }>).filter((e) => /fence|restart|peer/.test(e.type));
    if (power !== "poweredOff") throw new Error(`nest-a not fenced (vSphere power state ${power})`);
    if (resume < lastTick) throw new Error(`replica lost acknowledged writes: resume=${resume} < last tick ${lastTick}`);
    return {
      detail: `nest-a hung (vSphere suspend) -> nest-b detected it, fenced via Redfish (vSphere power state now ${power}; BMC audit ${JSON.stringify(audit)}), restarted vm-r from its synchronous replica in ${tRestart - tFail} ms; guest resumed at ${resume} (last tick on nest-a ${lastTick}: no acknowledged write lost)`,
      evidence: { events: ev, restarted, audit },
    };
  });

  await step("42-fenced-host-returns", async () => {
    const on = await fetch(`${BMC_URL}/redfish/v1/Systems/nest-a/Actions/ComputerSystem.Reset`, {
      method: "POST",
      headers: { Authorization: `Basic ${Buffer.from(`fence:${BMC_PASS}`).toString("base64")}`, "Content-Type": "application/json" },
      body: JSON.stringify({ ResetType: "On" }),
    });
    if (on.status !== 204) throw new Error(`BMC On -> ${on.status}`);
    const t0 = Date.now();
    const h = await hostUp("a");
    await pushGuest("a"); // test fixture only; networks and HA config must come back on their own
    const restored = await assertProfileRestored("a");
    const list = await api<{ items: Array<{ id: string }> }>("a", "GET", "/host/v1/vms");
    if (list.items.some((v) => ["vm-r", "vm-c"].includes(v.id))) throw new Error(`nest-a still lists ${list.items.map((v) => v.id).join(",")}`);
    return {
      detail: `nest-a powered on via Redfish, rebooted from the ISO + seed and rejoined in ${Date.now() - t0} ms (host_id ${String(h.host_id)}); restored itself from its host profile on the NFS datastore (${restored}, nothing re-pushed); runs none of the VMs the cluster restarted elsewhere`,
      evidence: { vms: list.items, profile_restore: h.profile_restore },
    };
  });

  await step("50-ha-network-partition", async () => {
    // vm-a (NFS) lives on nest-b since step 30; partition nest-b and expect nest-a to fence it and take vm-a over.
    await waitFor("vm-a running on nest-b", async () => (await api("b", "GET", "/host/v1/vms/vm-a").catch(() => null))?.power_state === "poweredOn", 30_000, 1000);
    await sleep(3000);
    const tFail = Date.now();
    const disc = await govc("device.disconnect", "-vm", VMNAME.b, "ethernet-0");
    if (disc.code !== 0) throw new Error(`vSphere NIC disconnect failed: ${disc.out}`);
    const v = await waitFor("vm-a restarted on nest-a", async () => {
      const x = await api("a", "GET", "/host/v1/vms/vm-a").catch(() => null);
      return x && x.power_state === "poweredOn" ? x : null;
    }, 180_000, 1000);
    const tRestart = Date.now();
    const power = (await govc("vm.info", "-json", VMNAME.b)).out.match(/"powerState"\s*:\s*"(\w+)"/)?.[1];
    const ev = ((await api("a", "GET", "/host/v1/ha")).events as Array<{ type: string; detail: string }>).filter((e) => /fence|restart|peer/.test(e.type));
    if (power !== "poweredOff") throw new Error(`nest-b not fenced (vSphere power state ${power})`);
    return {
      detail: `nest-b's NIC disconnected in vSphere -> nest-a (isolation address ${NFS_IP} still reachable, so not itself isolated) declared ${ev.find((e) => /peer\.(failed|isolated)/.test(e.type))?.type || "peer failed"}, fenced nest-b via Redfish (now ${power}), restarted vm-a from NFS in ${tRestart - tFail} ms`,
      evidence: { events: ev, vm: v },
    };
  });

  await step("51-restore-partitioned-host", async () => {
    await govc("device.connect", "-vm", VMNAME.b, "ethernet-0");
    const on = await fetch(`${BMC_URL}/redfish/v1/Systems/nest-b/Actions/ComputerSystem.Reset`, {
      method: "POST",
      headers: { Authorization: `Basic ${Buffer.from(`fence:${BMC_PASS}`).toString("base64")}`, "Content-Type": "application/json" },
      body: JSON.stringify({ ResetType: "On" }),
    });
    if (on.status !== 204) throw new Error(`BMC On -> ${on.status}`);
    await hostUp("b");
    const restored = await assertProfileRestored("b");
    const list = await api<{ items: Array<{ id: string }> }>("b", "GET", "/host/v1/vms");
    if (list.items.some((v) => v.id === "vm-a")) throw new Error("nest-b still lists vm-a after rejoin");
    const onA = await api("a", "GET", "/host/v1/vms/vm-a");
    return { detail: `nest-b reconnected + powered on via Redfish, rebooted clean and restored itself from its host profile (${restored}); vm-a stays on nest-a (${String(onA.power_state)})` };
  });

  const failed = results.filter((r) => !r.pass).length;
  console.log(`RESULT: ${results.length - failed}/${results.length} passed`);
  process.exit(failed ? 1 : 0);
}

main().catch((e) => {
  console.error(e);
  process.exit(2);
});
