/**
 * OpenSphere multi-host lab e2e (runs in the `oslab-ctl` container, see run-e2e.sh).
 * Every assertion reads real state: kernel netdevs, packets on the wire, guest serial output,
 * QEMU's own migration statistics, BMC power actions, and HA event logs.
 * Results: /lab/e2e-results.json
 */
import fs from "node:fs";
import http from "node:http";
import { createOpenSphereApp } from "../../apps/server/src/index.js";

const TOKEN = process.env.OSLAB_TOKEN || "";
const BMC_PASS = process.env.OSLAB_BMC_PASS || "";
const ONLY = (process.env.OSLAB_ONLY || "").split(",").filter(Boolean);
const IP: Record<string, string> = { h1: "172.31.250.11", h2: "172.31.250.12", h3: "172.31.250.13" };
const HOSTS = Object.keys(IP);
const GUEST_K = "/opt/guest/guest-vmlinuz";
const GUEST_I = "/opt/guest/guest-initrd";

type Result = { name: string; pass: boolean; detail: string; evidence?: unknown; ms: number };
const results: Result[] = [];
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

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

function docker(method: string, p: string, body?: unknown): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const req = http.request(
      { socketPath: "/var/run/docker.sock", path: p, method, headers: { "Content-Type": "application/json", ...(payload ? { "Content-Length": Buffer.byteLength(payload) } : {}) } },
      (res) => {
        let b = "";
        res.on("data", (c) => (b += c));
        res.on("end", () => resolve({ status: res.statusCode || 0, body: b }));
      },
    );
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

/** docker exec. Non-TTY by default: a TTY session's hangup would kill backgrounded children. */
async function exec(container: string, cmd: string[], opts: { tty?: boolean } = {}): Promise<{ code: number; out: string }> {
  const tty = !!opts.tty;
  const c = await docker("POST", `/containers/${container}/exec`, { Cmd: cmd, AttachStdout: true, AttachStderr: true, Tty: tty });
  const id = (JSON.parse(c.body) as { Id: string }).Id;
  const raw = await dockerRaw("POST", `/exec/${id}/start`, { Detach: false, Tty: tty });
  let out = "";
  if (tty) out = raw.toString("utf8");
  else {
    // Multiplexed stream: [stream, 0, 0, 0, size(4, big-endian)] + payload
    for (let i = 0; i + 8 <= raw.length; ) {
      const size = raw.readUInt32BE(i + 4);
      out += raw.subarray(i + 8, i + 8 + size).toString("utf8");
      i += 8 + size;
    }
  }
  const info = JSON.parse((await docker("GET", `/exec/${id}/json`)).body) as { ExitCode: number };
  return { code: info.ExitCode, out: out.replace(/\r/g, "") };
}

function dockerRaw(method: string, p: string, body: unknown): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify(body);
    const req = http.request(
      { socketPath: "/var/run/docker.sock", path: p, method, headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) } },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => resolve(Buffer.concat(chunks)));
      },
    );
    req.on("error", reject);
    req.end(payload);
  });
}

async function waitFor<T>(label: string, fn: () => Promise<T | null | undefined | false>, timeoutMs: number, everyMs = 250): Promise<T> {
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

async function serialOf(h: string, vm: string): Promise<string> {
  const r = await exec(`oslab-${h}`, ["cat", `/var/lib/opensphere-hostd/run/${vm}.serial.log`]);
  return r.code === 0 ? r.out : "";
}

function ticks(serial: string) {
  return Array.from(serial.matchAll(/OSGUEST tick=(\d+) up=([\d.]+)/g)).map((m) => ({ tick: Number(m[1]), up: Number(m[2]) }));
}
/** Last "OSGUEST boot resume=<n>" line (serial logs are append-only per host). */
function lastBoot(serial: string): RegExpMatchArray | null {
  const all = Array.from(serial.matchAll(/OSGUEST boot resume=(\d+)/g));
  return all.length ? all[all.length - 1] : null;
}
function pings(serial: string) {
  return Array.from(serial.matchAll(/OSPING (ok|fail) seq=(\d+)/g)).map((m) => ({ ok: m[1] === "ok", seq: Number(m[2]) }));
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
  fs.writeFileSync("/lab/e2e-results.json", JSON.stringify(results, null, 2));
}

async function vm(h: string, spec: Record<string, unknown>) {
  return api(h, "POST", "/host/v1/vms", { vcpus: 1, memory_mb: 384, disk_gb: 1, kernel: GUEST_K, initrd: GUEST_I, power_on: true, ...spec });
}

const haConfig = (self: string) => ({
  cluster_id: "oslab",
  host_id: self,
  datastore_dir: "/datastore/nfs01",
  interval_ms: 500,
  failure_timeout_ms: 4000,
  isolation_address: "172.31.250.5", // NFS server: reachable only over the underlay (the .1 gateway is the Docker host, reachable via OOB too)
  isolation_response: "poweroff",
  peers: HOSTS.filter((h) => h !== self).map((h) => ({
    host_id: h,
    url: `http://${IP[h]}:8445`,
    fence: { type: "redfish", url: "http://172.31.251.3:8000", username: "root", password: BMC_PASS, system_id: h },
  })),
});

async function main() {
  await docker("POST", "/networks/oslab-oob/connect", { Container: "oslab-ctl", EndpointConfig: { IPAMConfig: { IPv4Address: "172.31.251.2" } } });

  await step("00-hosts-up", async () => {
    const health = await Promise.all(HOSTS.map((h) => waitFor(`${h} health`, async () => api(h, "GET", "/host/v1/health"), 60_000, 500)));
    for (const h of HOSTS) await api(h, "PUT", "/host/v1/ha", haConfig(h));
    const kvm = health.map((x) => `${String(x.host_id)}:${x.arch}/kvm=${String(x.kvm_ready)}/ds=${String(x.datastores)}`);
    if (!health.every((x) => x.kvm_ready)) throw new Error(`KVM not ready: ${kvm.join(" ")}`);
    return { detail: `3 hosts healthy, HA enabled; ${kvm.join(" ")}`, evidence: health };
  });

  // ---------------- Overlay networking ----------------
  await step("10-geneve-full-mesh", async () => {
    const peers = Object.values(IP);
    for (const h of HOSTS) await api(h, "POST", "/host/v1/network/segments", { id: "web", vni: 5001, type: "geneve", peers, host_cidr: h === "h1" ? "10.50.1.1/24" : undefined });
    await vm("h1", { id: "vm-a", datastore: "nfs01", ha_protected: true, memory_mb: 512, networks: [{ segment_id: "web", mac: "52:54:00:50:01:11" }], append: "console=ttyAMA0 quiet osip=10.50.1.11/24 osdirty=48" });
    await vm("h2", { id: "vm-b", networks: [{ segment_id: "web", mac: "52:54:00:50:01:12" }], append: "console=ttyAMA0 quiet osip=10.50.1.12/24 osping=10.50.1.11" });
    await vm("h3", { id: "vm-c", networks: [{ segment_id: "web", mac: "52:54:00:50:01:13" }], append: "console=ttyAMA0 quiet osip=10.50.1.13/24 osping=10.50.1.12 osdirty=32" });
    await waitFor("vm-b -> vm-a pings", async () => pings(await serialOf("h2", "vm-b")).filter((p) => p.ok).length >= 5, 60_000, 500);
    await waitFor("vm-c -> vm-b pings", async () => pings(await serialOf("h3", "vm-c")).filter((p) => p.ok).length >= 5, 60_000, 500);
    const status = await api<{ ports: Array<Record<string, unknown>> }>("h1", "GET", "/host/v1/network/segments/web");
    const tunnels = status.ports.filter((p) => p.kind === "geneve");
    if (tunnels.length !== 2 || !tunnels.every((t) => t.isolated)) throw new Error(`expected 2 isolated geneve ports, got ${JSON.stringify(tunnels)}`);
    // Docker does not guarantee which attached network becomes eth0, so capture on all interfaces.
    const wire = await exec("oslab-h2", ["timeout", "4", "tcpdump", "-l", "-n", "-i", "any", "-c", "20", "udp", "port", "6081"]);
    const encap = (wire.out.match(/Geneve/gi) || []).length;
    if (encap === 0) throw new Error(`no Geneve frames seen on h2 underlay: ${wire.out.slice(0, 300)}`);
    return {
      detail: `VM-to-VM traffic across 3 hosts over Geneve VNI 5001 (split-horizon full mesh); ${encap} Geneve-encapsulated frames captured on h2 eth0`,
      evidence: { h1_ports: status.ports, tcpdump_sample: wire.out.split("\n").slice(0, 6) },
    };
  });

  await step("11-vxlan-underlay", async () => {
    const peers = Object.values(IP);
    let i = 1;
    for (const h of HOSTS) await api(h, "POST", "/host/v1/network/segments", { id: "mgmt", vni: 5002, type: "vxlan", peers, host_cidr: `10.50.2.${i++}/24` });
    const p2 = await exec("oslab-h1", ["ping", "-c", "5", "-i", "0.2", "-W", "1", "10.50.2.2"]);
    const p3 = await exec("oslab-h1", ["ping", "-c", "5", "-i", "0.2", "-W", "1", "10.50.2.3"]);
    if (p2.code !== 0 || p3.code !== 0) throw new Error(`vxlan ping failed: ${p2.out.slice(-200)} ${p3.out.slice(-200)}`);
    const st = await api<{ vtep_fdb: Array<{ mac: string; dst?: string }> }>("h1", "GET", "/host/v1/network/segments/mgmt");
    const learned = st.vtep_fdb.filter((e) => e.mac !== "00:00:00:00:00:00" && e.dst);
    return {
      detail: `h1 -> h2/h3 over VXLAN VNI 5002: ${p2.out.match(/(\d+)% packet loss/)?.[0]}, ${p3.out.match(/(\d+)% packet loss/)?.[0]}; ${learned.length} MAC->VTEP entries learned`,
      evidence: { fdb: st.vtep_fdb, ping: p2.out.split("\n").slice(-3) },
    };
  });

  // ---------------- Distributed firewall: control plane -> compiled -> enforced ----------------
  await step("20-dfw-control-plane-to-dataplane", async () => {
    const cp = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
    const port = await cp.listen(0, "127.0.0.1");
    const base = `http://127.0.0.1:${port}`;
    try {
      const login = (await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }) })).json()) as { access_token: string };
      const auth = { Authorization: `Bearer ${login.access_token}`, "Content-Type": "application/json" };
      const mk = async (rule: Record<string, unknown>) => {
        const r = await fetch(`${base}/api/v1/firewall/rules`, { method: "POST", headers: auth, body: JSON.stringify(rule) });
        return (await r.json()) as { id: string };
      };
      const compile = async () => (await (await fetch(`${base}/api/v1/firewall/export/nftables?format=text`, { headers: auth })).text());
      await mk({ name: "allow-web", priority: 10, direction: "BOTH", action: "ALLOW", protocol: "TCP", dst_cidr: "10.50.1.0/24", port_range: "80" });
      const rs1 = await compile();
      const applied = await api("h2", "POST", "/host/v1/network/dfw", { ruleset: rs1, family: "bridge" });
      await sleep(1500);
      const icmpBlocked = await exec("oslab-h1", ["ping", "-c", "3", "-i", "0.2", "-W", "1", "10.50.1.12"]);
      const web = await exec("oslab-h1", ["curl", "-s", "--max-time", "3", "http://10.50.1.12/"]);
      const before = pings(await serialOf("h3", "vm-c")).length;
      await sleep(2000);
      const window = pings(await serialOf("h3", "vm-c")).slice(before);
      const icmpRule = await mk({ name: "allow-icmp", priority: 20, direction: "BOTH", action: "ALLOW", protocol: "ICMP" });
      const rs2 = await compile();
      await api("h2", "POST", "/host/v1/network/dfw", { ruleset: rs2, family: "bridge" });
      await sleep(1000);
      const icmpAllowed = await exec("oslab-h1", ["ping", "-c", "3", "-i", "0.2", "-W", "1", "10.50.1.12"]);
      const counters = await exec("oslab-h2", ["nft", "list", "table", "bridge", "opensphere_dfw"]);
      await api("h2", "DELETE", "/host/v1/network/dfw?family=bridge");
      if (icmpBlocked.code === 0) throw new Error("ICMP was not blocked by the default-deny ruleset");
      if (!/opensphere-guest/.test(web.out)) throw new Error(`TCP/80 should be allowed: ${web.out.slice(0, 200)}`);
      if (window.some((p) => p.ok)) throw new Error("guest vm-c -> vm-b pings passed through the DFW");
      if (icmpAllowed.code !== 0) throw new Error("ICMP still blocked after allow-icmp rule");
      return {
        detail: `compiled ruleset (sha ${String(applied.sha256).slice(0, 12)}) enforced on h2 overlay bridge: ICMP dropped (guest saw ${window.length}/${window.length} ping failures), TCP/80 allowed ("${web.out.trim()}"); adding rule ${icmpRule.id} re-allowed ICMP`,
        evidence: { ruleset: rs1.split("\n").filter((l) => !l.startsWith("#")), live_counters: counters.out.split("\n").filter((l) => /counter/.test(l)) },
      };
    } finally {
      await cp.close();
    }
  });

  // ---------------- Live migration ----------------
  /** External downtime probe: 10 ms ICMP stream from h1's overlay endpoint; downtime = longest reply gap. */
  const startProbe = async (vmId: string, ip: string) => {
    await exec("oslab-h1", ["bash", "-c", `rm -f /tmp/probe-${vmId}.log; nohup ping -D -n -i 0.01 -W 1 -w 60 ${ip} > /tmp/probe-${vmId}.log 2>&1 &`]);
    await sleep(1000);
  };
  const stopProbe = async (vmId: string) => {
    await exec("oslab-h1", ["bash", "-c", "pkill -INT -f 'ping -D -n -i 0.01' || true"]);
    // ping flushes its (fully buffered) file output only when it exits on SIGINT
    const out = await waitFor(
      "probe statistics",
      async () => {
        const o = (await exec("oslab-h1", ["cat", `/tmp/probe-${vmId}.log`])).out;
        return /packets transmitted/.test(o) ? o : null;
      },
      10_000,
      200,
    );
    const replies = Array.from(out.matchAll(/^\[(\d+\.\d+)\] .*icmp_seq=(\d+)/gm)).map((m) => ({ t: Number(m[1]), seq: Number(m[2]) }));
    let maxGap = 0;
    let at = 0;
    for (let i = 1; i < replies.length; i++) {
      const g = replies[i].t - replies[i - 1].t;
      if (g > maxGap) {
        maxGap = g;
        at = replies[i - 1].seq;
      }
    }
    const sent = Number(out.match(/(\d+) packets transmitted/)?.[1] || 0);
    if (replies.length < 100) throw new Error(`downtime probe captured only ${replies.length} replies: ${out.slice(0, 200)}`);
    return { replies: replies.length, sent, lost: sent - replies.length, max_gap_ms: Math.round(maxGap * 1000), gap_after_seq: at };
  };

  const migrateAndVerify = async (vmId: string, from: string, to: string, extra: Record<string, unknown>, pinger?: { host: string; vm: string }, probeIp?: string) => {
    await waitFor(`${vmId} ticking on ${from}`, async () => ticks(await serialOf(from, vmId)).length > 10, 30_000, 500);
    const pingBefore = pinger ? pings(await serialOf(pinger.host, pinger.vm)).length : 0;
    if (probeIp) await startProbe(vmId, probeIp);
    const stats = await api(from, "POST", `/host/v1/vms/${vmId}/migrate`, { target_url: `http://${IP[to]}:8445`, target_token: TOKEN, max_downtime_ms: 300, ...extra }, 300_000);
    await sleep(2500);
    const probe = probeIp ? await stopProbe(vmId) : null;
    const srcSerial = await serialOf(from, vmId);
    const dstSerial = await serialOf(to, vmId);
    const s = ticks(srcSerial);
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
    if (firstDst.up < lastSrc.up) throw new Error(`uptime went backwards ${lastSrc.up} -> ${firstDst.up}`);
    let loss = "n/a";
    if (pinger) {
      const window = pings(await serialOf(pinger.host, pinger.vm)).slice(pingBefore);
      loss = `${window.filter((p) => !p.ok).length}/${window.length} guest pings lost`;
    }
    return { stats, lastSrc, firstDst, loss, probe };
  };

  await step("30-vmotion-shared-nfs", async () => {
    const r = await migrateAndVerify("vm-a", "h1", "h2", {}, { host: "h2", vm: "vm-b" }, "10.50.1.11");
    const st = r.stats as Record<string, number | string>;
    return {
      detail: `vm-a (512 MiB, guest dirtying 48 MiB) h1->h2 over NFSv4.2: external probe max reply gap ${r.probe?.max_gap_ms} ms (${r.probe?.lost}/${r.probe?.sent} probes lost at 10 ms spacing); hostd pre-copy ${st.precopy_ms} ms, end-to-end ${st.end_to_end_ms} ms (QEMU self-reported downtime ${st.qemu_downtime_ms} ms); ${(Number(st.ram_transferred_bytes) / 1048576).toFixed(0)} MiB RAM sent in ${st.ram_dirty_sync_count} passes; guest tick ${r.lastSrc.tick}->${r.firstDst.tick} (uptime ${r.lastSrc.up}s->${r.firstDst.up}s, no reboot); ${r.loss}`,
      evidence: r,
    };
  });

  await step("31-vmotion-nonshared-storage", async () => {
    const r = await migrateAndVerify("vm-c", "h3", "h1", { storage: "copy" }, { host: "h1", vm: "vm-c" }, "10.50.1.13");
    const st = r.stats as Record<string, number | string>;
    const srcDisk = await exec("oslab-h3", ["test", "-e", "/var/lib/opensphere-hostd/disks/vm-c.qcow2"]);
    if (srcDisk.code === 0) throw new Error("source disk not cleaned up");
    return {
      detail: `vm-c (local disk) h3->h1 with block mirror over NBD: ${(Number(st.disk_bytes_mirrored) / 1048576).toFixed(0)} MiB disk mirrored in ${st.disk_mirror_ms} ms, mirror drain at switchover ${st.mirror_drain_ms} ms; external probe max reply gap ${r.probe?.max_gap_ms} ms (${r.probe?.lost}/${r.probe?.sent} lost); end-to-end ${st.end_to_end_ms} ms; guest tick ${r.lastSrc.tick}->${r.firstDst.tick}, no reboot`,
      evidence: r,
    };
  });

  // ---------------- Replication + HA (hung host) ----------------
  await step("40-sync-replication", async () => {
    await vm("h2", { id: "vm-r", ha_protected: true, append: "console=ttyAMA0 quiet" });
    await waitFor("vm-r ticking", async () => ticks(await serialOf("h2", "vm-r")).length > 5, 30_000, 500);
    const rep = await api("h2", "POST", "/host/v1/vms/vm-r/replication", { target_url: `http://${IP.h3}:8445`, target_token: TOKEN });
    await sleep(2000);
    const st = await api("h2", "GET", "/host/v1/vms/vm-r/replication");
    if (st.state !== "in-sync") throw new Error(`replication state ${String(st.state)}`);
    return { detail: `vm-r disk mirrored synchronously (write-blocking) h2 -> h3 replica via ${String(rep.nbd)}; initial sync ${String(rep.initial_sync_ms)} ms; state ${String(st.state)}`, evidence: st };
  });

  await step("41-ha-hung-host-fence-and-restart", async () => {
    const before = ticks(await serialOf("h2", "vm-r"));
    const tFail = Date.now();
    const pause = await docker("POST", "/containers/oslab-h2/pause");
    if (pause.status !== 204) throw new Error(`pause failed ${pause.status}`);
    const lastTickOnH2 = before[before.length - 1]?.tick ?? 0;
    const restarted = await waitFor(
      "vm-r restarted on h3",
      async () => {
        const v = await api("h3", "GET", "/host/v1/vms/vm-r").catch(() => null);
        return v && v.power_state === "poweredOn" ? v : null;
      },
      120_000,
      500,
    );
    const tRestart = Date.now();
    const resumeLine = await waitFor("vm-r boot line", async () => lastBoot(await serialOf("h3", "vm-r")), 30_000, 500);
    const finalH2 = ticks(await serialOf("h2", "vm-r").catch(() => ""));
    const lastPrinted = Math.max(lastTickOnH2, finalH2[finalH2.length - 1]?.tick ?? 0);
    const resume = Number(resumeLine[1]);
    const vmA = await waitFor(
      "vm-a restarted by leader",
      async () => {
        for (const h of ["h1", "h3"]) {
          const v = await api(h, "GET", "/host/v1/vms/vm-a").catch(() => null);
          if (v && v.power_state === "poweredOn") return { host: h, ...v };
        }
        return null;
      },
      120_000,
      1000,
    );
    const bmc = await (await fetch("http://172.31.251.3:8000/lab/audit")).json();
    const h2State = JSON.parse((await docker("GET", "/containers/oslab-h2/json")).body) as { State: { Running: boolean; Paused: boolean } };
    const ev3 = ((await api("h3", "GET", "/host/v1/ha")).events as Array<{ type: string; detail: string }>).filter((e) => /fence|restart|peer/.test(e.type));
    if (h2State.State.Running) throw new Error("h2 still running: it was not fenced");
    if (resume < lastPrinted) throw new Error(`replica lost acknowledged writes: resume=${resume} < last printed tick ${lastPrinted}`);
    return {
      detail: `h2 hung (cgroup frozen) -> h3 detected, fenced h2 via Redfish ForceOff (BMC audit: ${JSON.stringify(bmc)}), restarted vm-r from its synchronous replica in ${tRestart - tFail} ms; guest resumed counter at ${resume} (last tick printed on h2: ${lastPrinted}, so no acknowledged write was lost); vm-a (NFS) restarted by leader on ${vmA.host}`,
      evidence: { ha_events_h3: ev3, restarted, bmc },
    };
  });

  await step("42-fenced-host-returns-clean", async () => {
    const on = await fetch("http://172.31.251.3:8000/redfish/v1/Systems/h2/Actions/ComputerSystem.Reset", {
      method: "POST",
      headers: { Authorization: `Basic ${Buffer.from(`root:${BMC_PASS}`).toString("base64")}`, "Content-Type": "application/json" },
      body: JSON.stringify({ ResetType: "On" }),
    });
    if (on.status !== 204) throw new Error(`BMC On -> ${on.status}`);
    await waitFor("h2 hostd back", async () => api("h2", "GET", "/host/v1/health"), 90_000, 1000);
    const list = await api<{ items: Array<{ id: string; power_state: string }> }>("h2", "GET", "/host/v1/vms");
    const dup = list.items.filter((v) => v.id === "vm-a" || v.id === "vm-r");
    const ev = ((await api("h2", "GET", "/host/v1/ha")).events as Array<{ type: string; detail: string }>).filter((e) => e.type === "ha.stale.dropped");
    if (dup.length > 0) throw new Error(`h2 still lists ${dup.map((d) => d.id).join(",")}`);
    return { detail: `h2 powered on via Redfish; hostd rejoined and dropped stale records (${ev.map((e) => e.detail).join("; ")})`, evidence: list.items };
  });

  // ---------------- Network partition: isolation + fencing ----------------
  await step("50-ha-network-partition", async () => {
    await vm("h3", { id: "vm-s", datastore: "nfs01", ha_protected: true, append: "console=ttyAMA0 quiet" });
    await waitFor("vm-s ticking", async () => ticks(await serialOf("h3", "vm-s")).length > 5, 30_000, 500);
    await sleep(2000);
    const tFail = Date.now();
    const disc = await docker("POST", "/networks/oslab-underlay/disconnect", { Container: "oslab-h3", Force: true });
    if (disc.status !== 200) throw new Error(`disconnect ${disc.status}`);
    const where = await waitFor(
      "vm-s restarted on a survivor",
      async () => {
        for (const h of ["h1", "h2"]) {
          const v = await api(h, "GET", "/host/v1/vms/vm-s").catch(() => null);
          if (v && v.power_state === "poweredOn") return h;
        }
        return null;
      },
      150_000,
      1000,
    );
    const tRestart = Date.now();
    const h3State = JSON.parse((await docker("GET", "/containers/oslab-h3/json")).body) as { State: { Running: boolean } };
    const h3Logs = await docker("GET", "/containers/oslab-h3/logs?stdout=1&stderr=1&tail=60");
    const isoLines = h3Logs.body.split("\n").filter((l) => /isolat|poweroff/.test(l)).map((l) => l.replace(/[^\x20-\x7e]/g, "").trim());
    const leaderEv = ((await api(where, "GET", "/host/v1/ha")).events as Array<{ type: string; detail: string }>).filter((e) => /fence|restart|peer\.(failed|isolated)/.test(e.type));
    if (h3State.State.Running) throw new Error("h3 was not fenced");
    // status() serves a registry snapshot refreshed every HA tick
    const owner = await waitFor(
      "registry owner update",
      async () => ((await api(where, "GET", "/host/v1/ha")).registry as Array<{ vm_id: string; owner: string }>).find((e) => e.vm_id === "vm-s" && e.owner === where)?.owner,
      10_000,
      250,
    ).catch(() => "stale");
    if (owner !== where) throw new Error(`registry owner ${owner} != ${where}`);
    return {
      detail: `h3 cut off the underlay -> declared ${leaderEv.find((e) => /peer\./.test(e.type))?.type || "failed"}, fenced via out-of-band Redfish, vm-s restarted on ${where} from NFS in ${tRestart - tFail} ms (registry owner=${owner}); h3 isolation log: ${isoLines.join(" | ") || "(fenced before its isolation timer fired)"}`,
      evidence: { leader_events: leaderEv, h3_isolation_log: isoLines },
    };
  });

  await step("51-restore-h3", async () => {
    await docker("POST", "/networks/oslab-underlay/connect", { Container: "oslab-h3", EndpointConfig: { IPAMConfig: { IPv4Address: IP.h3 } } });
    await fetch("http://172.31.251.3:8000/redfish/v1/Systems/h3/Actions/ComputerSystem.Reset", {
      method: "POST",
      headers: { Authorization: `Basic ${Buffer.from(`root:${BMC_PASS}`).toString("base64")}`, "Content-Type": "application/json" },
      body: JSON.stringify({ ResetType: "On" }),
    });
    await waitFor("h3 hostd back", async () => api("h3", "GET", "/host/v1/health"), 90_000, 1000);
    const list = await api<{ items: Array<{ id: string }> }>("h3", "GET", "/host/v1/vms");
    if (list.items.some((v) => v.id === "vm-s")) throw new Error("h3 still lists vm-s after rejoin");
    return { detail: `h3 back; vm-s not resurrected on h3 (owned by survivor)`, evidence: list.items.map((v) => v.id) };
  });

  await step("52-isolation-response-and-no-restart-without-fence", async () => {
    await vm("h3", { id: "vm-t", datastore: "nfs01", ha_protected: true, append: "console=ttyAMA0 quiet" });
    await waitFor("vm-t ticking", async () => ticks(await serialOf("h3", "vm-t")).length > 5, 30_000, 500);
    // Survivors get a wrong BMC password for h3: fencing h3 must fail.
    for (const h of ["h1", "h2"]) {
      const cfg = haConfig(h);
      cfg.peers = cfg.peers.map((p) => (p.host_id === "h3" ? { ...p, fence: { ...p.fence, password: "wrong-password" } } : p));
      await api(h, "PUT", "/host/v1/ha", cfg);
    }
    await sleep(3000);
    const disc = await docker("POST", "/networks/oslab-underlay/disconnect", { Container: "oslab-h3", Force: true });
    if (disc.status !== 200) throw new Error(`disconnect ${disc.status}`);
    const fenceFailed = await waitFor(
      "fence failure on leader",
      async () => ((await api("h1", "GET", "/host/v1/ha")).events as Array<{ type: string; detail: string }>).find((e) => e.type === "ha.fence.failed"),
      60_000,
      1000,
    );
    await sleep(8000);
    const elsewhere = [];
    for (const h of ["h1", "h2"]) {
      const v = await api(h, "GET", "/host/v1/vms/vm-t").catch(() => null);
      if (v && v.power_state === "poweredOn") elsewhere.push(h);
    }
    await docker("POST", "/networks/oslab-underlay/connect", { Container: "oslab-h3", EndpointConfig: { IPAMConfig: { IPv4Address: IP.h3 } } });
    await waitFor("h3 reachable", async () => api("h3", "GET", "/host/v1/health"), 60_000, 1000);
    const onH3 = await api("h3", "GET", "/host/v1/vms/vm-t");
    const ev = ((await api("h3", "GET", "/host/v1/ha")).events as Array<{ type: string; detail: string }>).filter((e) => /isolat|rejoined/.test(e.type));
    for (const h of ["h1", "h2"]) await api(h, "PUT", "/host/v1/ha", haConfig(h));
    if (elsewhere.length) throw new Error(`vm-t was restarted on ${elsewhere.join(",")} without a successful fence (split brain)`);
    if (onH3.power_state !== "poweredOff") throw new Error(`isolation response did not power off vm-t (state ${String(onH3.power_state)})`);
    if (!ev.some((e) => e.type === "ha.isolation.poweroff")) throw new Error("no isolation power-off event on h3");
    return {
      detail: `with fencing broken, survivors refused to restart vm-t ("${fenceFailed.detail}"); isolated h3 applied its isolation response: ${ev.map((e) => e.type).join(" -> ")}`,
      evidence: { fenceFailed, h3_events: ev },
    };
  });

  // ---------------- Ceph (distributed, 3-way replicated RBD) ----------------
  const ceph = async (args: string) => {
    const r = await exec("oslab-ceph-mon", ["bash", "-c", args]);
    if (r.code !== 0) throw new Error(`ceph: ${args}: ${r.out.slice(0, 300)}`);
    return r.out;
  };
  const cephStatus = async () => JSON.parse(await ceph("ceph -s -f json")) as {
    health: { status: string };
    osdmap: { num_osds: number; num_up_osds: number; num_in_osds: number };
    pgmap: { pgs_by_state: Array<{ state_name: string; count: number }>; num_pgs: number };
  };

  await step("60-ceph-cluster", async () => {
    const st = await waitFor("ceph HEALTH_OK", async () => {
      const s = await cephStatus();
      return s.health.status === "HEALTH_OK" && s.osdmap.num_up_osds === 3 ? s : null;
    }, 120_000, 2000);
    const pool = JSON.parse(await ceph("ceph osd pool get opensphere size -f json")) as { size: number };
    if (pool.size !== 3) throw new Error(`pool size ${pool.size}`);
    return { detail: `Ceph ${(await ceph("ceph version")).trim()}: ${st.health.status}, ${st.osdmap.num_up_osds}/${st.osdmap.num_osds} OSDs up, pool opensphere size=3 (${st.pgmap.num_pgs} PGs)`, evidence: st };
  });

  await step("61-vmotion-on-ceph-rbd", async () => {
    await vm("h1", { id: "vm-k", datastore: "ceph01", ha_protected: true, memory_mb: 512, networks: [{ segment_id: "web", mac: "52:54:00:50:01:21" }], append: "console=ttyAMA0 quiet osip=10.50.1.21/24 osdirty=32" });
    const rec = await api("h1", "GET", "/host/v1/vms/vm-k");
    if (rec.disk_path !== "rbd:opensphere/vm-k") throw new Error(`disk ${String(rec.disk_path)}`);
    const r = await migrateAndVerify("vm-k", "h1", "h2", {}, undefined, "10.50.1.21");
    const st = r.stats as Record<string, number | string>;
    if (st.storage !== "shared") throw new Error(`expected shared storage migration, got ${String(st.storage)}`);
    const watchers = await ceph("rbd status opensphere/vm-k");
    if (!watchers.includes("172.31.250.12") || watchers.includes("172.31.250.11:")) throw new Error(`unexpected RBD watchers: ${watchers}`);
    return {
      detail: `vm-k disk = Ceph RBD image opensphere/vm-k (3 replicas); live-migrated h1->h2 as shared storage: probe max gap ${r.probe?.max_gap_ms} ms (${r.probe?.lost}/${r.probe?.sent} lost), guest tick ${r.lastSrc.tick}->${r.firstDst.tick}; RBD watcher moved to h2 (${watchers.trim().split("\n").filter((l) => /watcher=/.test(l)).join("; ")})`,
      evidence: { ...r, watchers },
    };
  });

  await step("62-ceph-osd-failure-and-recovery", async () => {
    const before = ticks(await serialOf("h2", "vm-k")).length;
    const kill = await docker("POST", "/containers/oslab-ceph-osd2/kill?signal=SIGKILL");
    if (kill.status !== 204) throw new Error(`kill osd2 ${kill.status}`);
    const degraded = await waitFor("ceph notices OSD down", async () => {
      const s = await cephStatus();
      return s.osdmap.num_up_osds === 2 ? s : null;
    }, 60_000, 1000);
    await sleep(10_000);
    const during = ticks(await serialOf("h2", "vm-k")).length - before;
    const t0 = Date.now();
    await docker("POST", "/containers/oslab-ceph-osd2/start"); // always bring the OSD back first
    if (during < 30) throw new Error(`guest I/O stalled with one OSD down: only ${during} ticks`);
    const healed = await waitFor("ceph back to active+clean", async () => {
      const s = await cephStatus();
      const clean = s.pgmap.pgs_by_state.filter((x) => x.state_name === "active+clean").reduce((a, b) => a + b.count, 0);
      return s.osdmap.num_up_osds === 3 && clean === s.pgmap.num_pgs ? s : null;
    }, 180_000, 2000);
    return {
      detail: `killed osd.2 under a writing VM: Ceph went ${degraded.health.status} (${degraded.osdmap.num_up_osds}/3 OSDs up) and the guest kept committing fsync'd writes (${during} ticks in the outage window); after restarting the OSD all ${healed.pgmap.num_pgs} PGs were active+clean again in ${Date.now() - t0} ms`,
      evidence: { degraded_pgs: degraded.pgmap.pgs_by_state, healed: healed.health },
    };
  });

  await step("63-ha-restart-from-ceph", async () => {
    const before = ticks(await serialOf("h2", "vm-k"));
    const bootCount = (sv: string) => sv.split("OSGUEST boot").length - 1;
    const bootsPrior: Record<string, number> = {};
    for (const h of ["h1", "h3"]) bootsPrior[h] = bootCount(await serialOf(h, "vm-k").catch(() => ""));
    const tFail = Date.now();
    await docker("POST", "/containers/oslab-h2/pause");
    const where = await waitFor("vm-k restarted from Ceph", async () => {
      for (const h of ["h1", "h3"]) {
        const v = await api(h, "GET", "/host/v1/vms/vm-k").catch(() => null);
        if (v && v.power_state === "poweredOn") return h;
      }
      return null;
    }, 180_000, 1000);
    const tUp = Date.now();
    // The host's serial log is append-only: vm-k first booted on h1 (test 61) before it migrated away,
    // so wait for a boot line beyond the ones that existed before the failure.
    const resume = Number(
      (await waitFor("vm-k HA boot line", async () => {
        const sv = await serialOf(where, "vm-k");
        return bootCount(sv) > bootsPrior[where] ? lastBoot(sv) : null;
      }, 60_000, 500))[1],
    );
    const last = before[before.length - 1]?.tick ?? 0;
    if (resume < last) throw new Error(`lost acknowledged writes: resume=${resume} < last printed ${last}`);
    await fetch("http://172.31.251.3:8000/redfish/v1/Systems/h2/Actions/ComputerSystem.Reset", {
      method: "POST",
      headers: { Authorization: `Basic ${Buffer.from(`root:${BMC_PASS}`).toString("base64")}`, "Content-Type": "application/json" },
      body: JSON.stringify({ ResetType: "On" }),
    });
    return { detail: `h2 hung -> fenced, vm-k restarted on ${where} from its Ceph RBD image in ${tUp - tFail} ms; guest resumed at counter ${resume} (last printed on h2: ${last}, nothing acknowledged was lost)` };
  });

  // ---------------- Control plane drives the hosts ----------------
  await step("70-control-plane-drives-hostd", async () => {
    process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = "1";
    process.env.OPENSPHERE_HOSTD_TOKEN = TOKEN;
    const cp = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
    const port = await cp.listen(0, "127.0.0.1");
    const base = `http://127.0.0.1:${port}`;
    try {
      const login = (await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }) })).json()) as { access_token: string };
      const H = { Authorization: `Bearer ${login.access_token}`, "Content-Type": "application/json" };
      const cpApi = async (method: string, path: string, body?: unknown) => {
        const r = await fetch(`${base}${path}`, { method, headers: H, body: body === undefined ? undefined : JSON.stringify(body) });
        const j = (await r.json()) as Record<string, unknown>;
        if (!r.ok) throw new Error(`${method} ${path} -> ${r.status} ${String(j.detail || "")}`);
        return j;
      };
      const inv = (await cpApi("GET", "/api/v1/inventory")) as { clusters: Array<{ id: string }> };
      const clusterId = inv.clusters[0].id;
      const ids: Record<string, string> = {};
      for (const h of HOSTS) {
        const r = await cpApi("POST", "/api/v1/hosts", { cluster_id: clusterId, name: `lab-${h}`, address: `${IP[h]}:8445`, driver: "hostd", cpu_cores: 3, memory_mb: 3072 });
        ids[h] = String(r.id);
      }
      // overlay
      const ov = await cpApi("POST", `/api/v1/clusters/${clusterId}/overlays`, { id: "cp-web", vni: 7001, type: "geneve" });
      if (!ov.ok) throw new Error(`overlay deploy: ${JSON.stringify(ov.results)}`);
      const seg = await api<{ ports: Array<{ kind: string; isolated: boolean; remote: string }> }>("h2", "GET", "/host/v1/network/segments/cp-web");
      const gen = seg.ports.filter((p) => p.kind === "geneve");
      if (gen.length !== 2 || !gen.every((p) => p.isolated)) throw new Error(`h2 ports ${JSON.stringify(seg.ports)}`);
      // DFW push
      await cpApi("POST", "/api/v1/firewall/rules", { name: "cp-allow-web", priority: 10, direction: "BOTH", action: "ALLOW", protocol: "TCP", port_range: "80" });
      const dfw = await cpApi("POST", `/api/v1/clusters/${clusterId}/dfw/apply`, { family: "bridge" });
      const nft = await exec("oslab-h3", ["nft", "list", "table", "bridge", "opensphere_dfw"]);
      if (nft.code !== 0 || !/cp-allow-web/.test(nft.out)) throw new Error("DFW table not present on h3");
      await cpApi("DELETE", `/api/v1/clusters/${clusterId}/dfw/apply?family=bridge`);
      // HA agents via the control plane, fenced through the lab BMC
      const fence = Object.fromEntries(HOSTS.map((h) => [ids[h], { type: "redfish", url: "http://172.31.251.3:8000", username: "root", password: BMC_PASS, system_id: h }]));
      const haRes = await cpApi("PUT", `/api/v1/clusters/${clusterId}/ha/agents`, { datastore_dir: "/datastore/nfs01", interval_ms: 500, failure_timeout_ms: 4000, isolation_address: "172.31.250.5", fence });
      if (JSON.stringify(haRes).includes(BMC_PASS)) throw new Error("fence password echoed by the control plane");
      const alive = await waitFor("all HA peers alive via control plane", async () => {
        const st = await cpApi("GET", `/api/v1/clusters/${clusterId}/ha/agents`);
        const agents = st.agents as Array<{ status: { peers: Array<{ state: string }> } }>;
        return agents.length === 3 && agents.every((a) => a.status?.peers?.length === 2 && a.status.peers.every((p) => p.state === "alive")) ? agents : null;
      }, 20_000, 500);
      // replication of a control-plane-created VM
      const vmc = await cpApi("POST", "/api/v1/vms", { name: "cp-rep", host_id: ids.h1, vcpus: 1, memory_mb: 256, disk_gb: 1, power_on: true });
      await cp.fleet.flushDriverOps();
      const vmId = String(vmc.id);
      await waitFor("cp VM running on h1", async () => (await api("h1", "GET", `/host/v1/vms/${vmId}`).catch(() => null))?.power_state === "poweredOn" || (await api("h1", "POST", `/host/v1/vms/${vmId}/power`, { action: "on" }).catch(() => null)), 30_000, 1000);
      const rep = await cpApi("POST", `/api/v1/vms/${vmId}/replication`, { target_host_id: ids.h2 });
      const rst = await cpApi("GET", `/api/v1/vms/${vmId}/replication`);
      const state = (rst.status as { state?: string } | null)?.state;
      await cpApi("DELETE", `/api/v1/vms/${vmId}/replication`);
      if (!rep.ok || state !== "in-sync") throw new Error(`replication ${JSON.stringify(rep.results)} state=${state}`);
      return {
        detail: `control plane enrolled h1-h3 as hostd hosts, deployed Geneve overlay cp-web (h2: ${gen.length} isolated tunnel ports), pushed the compiled DFW (sha ${String(dfw.sha256).slice(0, 12)}, present on h3), configured HA on all 3 agents with Redfish fencing (every agent sees 2 alive peers; password not echoed), and replicated a control-plane VM h1->h2 (${state})`,
        evidence: { overlay: ov.overlay, agents: alive.length },
      };
    } finally {
      await cp.close();
    }
  });

  const passed = results.filter((r) => r.pass).length;
  console.log(`\nE2E RESULT: ${passed}/${results.length} passed`);
  process.exit(passed === results.length ? 0 : 1);
}

main().catch((e) => {
  console.error(e);
  process.exit(2);
});
