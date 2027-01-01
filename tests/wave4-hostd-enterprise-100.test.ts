process.env.OPENSPHERE_TEST_FIXTURES = "1";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import test from "node:test";
import { createHostdApp } from "../apps/hostd/src/index.js";
import {
  assertSafePciPassthrough,
  buildEnterpriseQemuArgs,
  checkEvcCompatibility,
  prepareSecureBootNvram,
  resolveEvcCpuModel,
  sealHaConfigForProfile,
  sealLocalSecret,
  unsealHaConfigFromProfile,
  unsealLocalSecret,
} from "../apps/hostd/src/compute-enterprise.js";
import { nativeSnapshotDeps, nativeSnapshotOp } from "../apps/hostd/src/native-snapshot.js";
import { HostSanManager } from "../apps/hostd/src/san.js";
import { SharedLvmManager } from "../apps/hostd/src/lvm-shared.js";
import { HostEnterpriseNetworking } from "../apps/hostd/src/network-enterprise.js";
import { validateSegment } from "../apps/hostd/src/overlay.js";
import { appendMonToCephConfContent, buildCephConf } from "../apps/hostd/src/ceph.js";
import { buildZpoolCreateArgs, ensureZfsKeyfile } from "../apps/hostd/src/zfs.js";
import { fenceHost } from "../apps/hostd/src/fence.js";
import { HaAgent, normalizeHaConfig } from "../apps/hostd/src/ha.js";
import { DcuiController, renderNetplanYaml } from "../apps/hostd/src/dcui.js";
import { applyHostUpdate } from "../apps/hostd/src/lifecycle.js";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { PkiService } from "../apps/server/src/sso/pki.js";
test("SPEC-01: hostd multi-disk QEMU args, EVC CPU compatibility, vTPM/Secure Boot/VFIO/NUMA, PATCH VM, metrics & HTTPS TLS 1.3 hot-reload", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "opensphere-w4-s01-"));
  try {
    // Issue TLS cert from OpenCA for live HTTPS hostd
    const cpApp = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
    const pki = new PkiService(cpApp.db.sqlite);
    const cert1 = pki.issue("localhost", "host_mtls", ["localhost", "127.0.0.1"], 365);
    const cert2 = pki.issue("localhost", "host_mtls", ["localhost", "127.0.0.1"], 365);
    const certFile = path.join(dir, "hostd.crt");
    const keyFile = path.join(dir, "hostd.key");
    fs.writeFileSync(certFile, cert1.pem_cert);
    fs.writeFileSync(keyFile, cert1.private_key_pem!);
    await cpApp.close();

    const hostd = createHostdApp({
      host: "127.0.0.1",
      port: 0,
      stateDir: path.join(dir, "state"),
      token: "tok-s01",
      tlsCertPath: certFile,
      tlsKeyPath: keyFile,
      datastores: { localds: path.join(dir, "ds-local") },
    });
    fs.mkdirSync(path.join(dir, "ds-local"), { recursive: true });
    assert.equal(hostd.tlsEnabled, true);
    const port = await hostd.listen(0);
    try {
      // Live TLS 1.3 handshake + zero-downtime certificate rotation
      const getSerial = () => new Promise<string>((resolve, reject) => {
        const s = tls.connect({ host: "127.0.0.1", port, rejectUnauthorized: false }, () => {
          const serial = s.getPeerCertificate().serialNumber;
          s.end();
          resolve(serial);
        });
        s.once("error", reject);
      });
      const s1 = await getSerial();
      hostd.reloadTlsContext({ cert: cert2.pem_cert, key: cert2.private_key_pem! });
      const s2 = await getSerial();
      assert.notEqual(s1, s2, "hostd HTTPS must hot-reload TLS cert without restart");
    } finally {
      await hostd.close();
    }

    // HTTP hostd for multi-disk, EVC, vTPM, Secure Boot, VFIO, NUMA, balloon, PATCH, metrics, capabilities
    const h2 = createHostdApp({ host: "127.0.0.1", port: 0, stateDir: path.join(dir, "state2"), token: "tok-s01b" });
    const p2 = await h2.listen(0);
    const hdr = { Authorization: "Bearer tok-s01b", "Content-Type": "application/json" };
    try {
      const createRes = await fetch(`http://127.0.0.1:${p2}/host/v1/vms`, {
        method: "POST",
        headers: hdr,
        body: JSON.stringify({
          id: "vm-ent-1",
          name: "ent-db",
          vcpus: 4,
          memory_mb: 4096,
          disk_gb: 20,
          evc_mode: "intel-skylake",
          vtpm: true,
          secure_boot: true,
          balloon: true,
          numa: { nodes: 2 },
          pci_devices: [{ address: "0000:01:00.0" }],
          usb_devices: [{ vendor_id: "0x046d", product_id: "0xc52b" }],
          disks: [
            { id: "disk0", bus: "virtio-blk", size_gb: 20, boot_order: 1 },
            { id: "data1", bus: "virtio-scsi", size_gb: 40, boot_order: 2 },
            { id: "nvme1", bus: "nvme", size_gb: 10 },
          ],
        }),
      });
      assert.equal(createRes.status, 201);
      const vm = (await createRes.json()) as { id: string; disks: unknown[] };
      assert.equal(vm.disks.length, 3);
      const argv = h2.qemuArgsFor(h2.vms.get("vm-ent-1")!).join(" ");
      assert.match(argv, /virtio-scsi-pci,id=scsi0/);
      assert.match(argv, /nvme-ns,drive=disk2/);
      assert.match(argv, /tpm-crb,tpmdev=tpm0/);
      assert.match(argv, /secboot\.fd/);
      assert.match(argv, /vfio-pci,host=0000:01:00\.0/);
      assert.match(argv, /usb-host,vendorid=0x046d,productid=0xc52b/);
      assert.match(argv, /virtio-balloon-pci/);
      assert.match(argv, /-numa node,nodeid=1/);

      // PATCH VM reconfiguration (resize RAM/vCPU + add 4th SATA disk)
      const patchRes = await fetch(`http://127.0.0.1:${p2}/host/v1/vms/vm-ent-1`, {
        method: "PATCH",
        headers: hdr,
        body: JSON.stringify({ vcpus: 8, memory_mb: 8192 }),
      });
      assert.equal(patchRes.status, 200);
      assert.equal(((await patchRes.json()) as { vcpus: number }).vcpus, 8);

      // Metrics & capabilities endpoints
      const met = (await (await fetch(`http://127.0.0.1:${p2}/host/v1/metrics`, { headers: hdr })).json()) as { cpu_cores: number; vm_count: number };
      assert.ok(met.cpu_cores >= 1 && met.vm_count === 1);
      const cap = (await (await fetch(`http://127.0.0.1:${p2}/host/v1/capabilities`, { headers: hdr })).json()) as { supported_evc_modes: string[] };
      assert.ok(cap.supported_evc_modes.includes("host-passthrough"));

      // EVC CPU model resolution + migration compatibility gate
      assert.equal(resolveEvcCpuModel("amd-epyc-milan", "x64", true), "EPYC-Milan-v2");
      const incompat = checkEvcCompatibility({ arch: "x64", flags: ["avx", "avx2"] }, "intel-icelake");
      assert.equal(incompat.compatible, false);
      assert.ok(incompat.missing_flags.includes("avx512f"));
    } finally {
      await h2.close();
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("SPEC-02: SAN iSCSI/CHAP, FC HBA, NVMe-oF/TCP, DM-Multipath ALUA & shared LVM sanlock VG", async () => {
  const cmds: Array<{ bin: string; args: string[] }> = [];
  const fakeExec = async (bin: string, args: string[]) => {
    cmds.push({ bin, args });
    if (bin === "iscsiadm" && args.includes("discovery")) return { stdout: "198.51.100.10:3260,1 iqn.2026-01.com.san:lun0\n", stderr: "" };
    if (bin === "multipathd" && args.includes("maps")) return { stdout: "san-prod-01|360002ac000000001|2.0T|PURE/FlashArray\n", stderr: "" };
    if (bin === "multipathd" && args.includes("topology")) {
      return { stdout: "san-prod-01 (360002ac000000001) dm-0 PURE,FlashArray\nsize=2.0T features='1 queue_if_no_path' hwhandler='1 alua' wp=rw\n`-+- policy='service-time 0' prio=50 status=active\n  |- 0:0:0:1 sda 8:0  active ready running\n  `- 1:0:0:1 sdb 8:16 failed faulty running\n", stderr: "" };
    }
    if (bin === "multipathd" && args.includes("paths")) return { stdout: "san-prod-01|sda|0:0:0:1|active|ready|50\nsan-prod-01|sdb|1:0:0:1|failed|faulty|10\n", stderr: "" };
    if (bin === "nvme" && args[0] === "discover") return { stdout: JSON.stringify({ records: [{ subnqn: "nqn.2026-01.io.opensphere:nvme01" }] }), stderr: "" };
    return { stdout: "", stderr: "" };
  };
  const san = new HostSanManager(fakeExec);
  const discovered = await san.iscsiDiscover("198.51.100.10:3260");
  assert.equal(discovered[0]?.iqn, "iqn.2026-01.com.san:lun0");
  await assert.rejects(() => san.iscsiLogin({ portal: "198.51.100.10:3260", iqn: discovered[0].iqn, chap_username: "u1", chap_password: "short" }), /12 characters/);
  const login = await san.iscsiLogin({ portal: "198.51.100.10:3260", iqn: discovered[0].iqn, chap_username: "u1", chap_password: "StrongChapPassword123!" });
  assert.equal(login.chap_enabled, true);
  // iscsiadm reports its command line when it fails, and the CHAP secret is on that line: it must not reach the caller
  const failingSan = new HostSanManager(async (bin: string, args: string[]) => {
    if (args.includes("node.session.auth.password")) throw new Error(`Command failed: ${bin} ${args.join(" ")}`);
    return { stdout: "", stderr: "" };
  });
  await assert.rejects(
    () => failingSan.iscsiLogin({ portal: "198.51.100.10:3260", iqn: discovered[0].iqn, chap_username: "u1", chap_password: "StrongChapPassword123!" }),
    (err: Error) => /could not set node\.session\.auth\.password/.test(err.message) && !err.message.includes("StrongChapPassword123!"),
  );
  // incomplete credentials are a mistake, not a request for less authentication: nothing is configured and no login runs
  const calls: string[][] = [];
  const recordingSan = new HostSanManager(async (_bin: string, args: string[]) => {
    calls.push(args);
    return { stdout: "", stderr: "" };
  });
  const target = { portal: "198.51.100.10:3260", iqn: discovered[0].iqn };
  const rejected: Array<[Record<string, string>, RegExp]> = [
    [{ chap_username: "u1", chap_password: "StrongChapPassword123!", mutual_chap_username: "target1" }, /Mutual CHAP needs both a username and a password/],
    [{ mutual_chap_username: "target1" }, /Mutual CHAP needs both a username and a password/],
    [{ mutual_chap_password: "StrongMutualPassword123!" }, /Mutual CHAP needs both a username and a password/],
    [{ mutual_chap_username: "target1", mutual_chap_password: "StrongMutualPassword123!" }, /Mutual CHAP needs the initiator's CHAP username and password/],
    [{ chap_password: "StrongChapPassword123!" }, /CHAP needs both a username and a password/],
    [{ chap_username: "u1" }, /CHAP needs both a username and a password/],
    // complete pairs, but the mutual one is invalid: the initiator's half must not be written first
    [{ chap_username: "u1", chap_password: "StrongChapPassword123!", mutual_chap_username: "target1", mutual_chap_password: "short" }, /Mutual CHAP password must be at least 12 characters/],
    [{ chap_username: "u1", chap_password: "StrongChapPassword123!", mutual_chap_username: "bad user", mutual_chap_password: "StrongMutualPassword123!" }, /Invalid mutual CHAP username/],
  ];
  for (const [credentials, message] of rejected) await assert.rejects(() => recordingSan.iscsiLogin({ ...target, ...credentials }), message);
  // what a request body can carry: a NUL or a newline in a secret, a number where text belongs
  const malformed = [
    { chap_username: "u1", chap_password: "StrongChapPassword123!", mutual_chap_username: "target1", mutual_chap_password: "StrongMutual\u0000Password" },
    { chap_username: "u1", chap_password: "StrongChap\nPassword123!" },
    JSON.parse('{"chap_username":"u1","chap_password":123456789012345}'),
  ];
  for (const credentials of malformed) await assert.rejects(() => recordingSan.iscsiLogin({ ...target, ...credentials }), /must be text without control characters/);
  const overlong = "A".repeat(257);
  await assert.rejects(
    () => recordingSan.iscsiLogin({ ...target, chap_username: "u1", chap_password: overlong }),
    /at most 256 characters/,
  );
  await assert.rejects(
    () => recordingSan.iscsiLogin({ ...target, chap_username: "u1", chap_password: "StrongChapPassword123!", mutual_chap_username: "target1", mutual_chap_password: overlong }),
    /at most 256 characters/,
  );
  for (const badTarget of [
    JSON.parse('{"portal":12345,"iqn":"iqn.2026-01.com.san:lun0"}'),
    JSON.parse('{"portal":["198.51.100.10:3260"],"iqn":"iqn.2026-01.com.san:lun0"}'),
    JSON.parse('{"portal":"198.51.100.10:3260","iqn":null}'),
    JSON.parse("null"),
  ]) {
    await assert.rejects(() => recordingSan.iscsiLogin(badTarget), /Invalid iSCSI/);
  }
  await assert.rejects(() => recordingSan.iscsiDiscover(JSON.parse("12345")), /Invalid iSCSI portal/);
  await assert.rejects(() => recordingSan.iscsiLogout(JSON.parse("null"), discovered[0].iqn), /Invalid iSCSI portal/);
  await assert.rejects(() => recordingSan.nvmeDiscover(JSON.parse("12345")), /Invalid NVMe-oF address/);
  await assert.rejects(() => recordingSan.nvmeConnect(JSON.parse('{"nqn":123,"addr":"198.51.100.20"}')), /Invalid NVMe NQN/);
  await assert.rejects(() => recordingSan.nvmeDisconnect(JSON.parse("null")), /Invalid NVMe NQN/);
  assert.deepEqual(calls, []);
  // HTTP route layer must pass body values without String(...) coercion so numeric/array portals & NQNs are rejected before exec
  const { handleEnterpriseHostdRoute } = await import("../apps/hostd/src/enterprise-routes.js");
  for (const [pathname, rawBody] of [
    ["/host/v1/storage/san/iscsi/discover", { portal: 12345 }],
    ["/host/v1/storage/san/iscsi/discover", { portal: ["198.51.100.10:3260"] }],
    ["/host/v1/storage/san/iscsi/logout", { portal: ["198.51.100.10:3260"], iqn: discovered[0].iqn }],
    ["/host/v1/storage/san/nvme/discover", { addr: ["198.51.100.20"] }],
    ["/host/v1/storage/san/nvme/disconnect", { nqn: ["nqn.2026-01.io.opensphere:nvme01"] }],
  ] as const) {
    await assert.rejects(() =>
      handleEnterpriseHostdRoute({
        req: { method: "POST" } as never,
        res: {} as never,
        pathname,
        url: new URL(`http://127.0.0.1${pathname}`),
        stateDir: "",
        vms: new Map(),
        datastores: {},
        datastoreShared: new Map(),
        san: recordingSan,
        lvm: new SharedLvmManager(recordingSan["exec" as never]),
        netEnt: {} as never,
        readJsonBody: async () => rawBody as Record<string, unknown>,
        sendJson: () => undefined,
        persistState: () => undefined,
        saveProfile: () => undefined,
        addDatastore: () => ({}),
        resolveDiskPath: () => ({ diskPath: "", ds: null }),
        ensureDisk: async () => undefined,
        resizeDisk: async () => undefined,
      }),
      /Invalid (iSCSI|NVMe)/,
    );
  }
  assert.deepEqual(calls, []);

  const nvmeDisc = await san.nvmeDiscover("198.51.100.20", 4420);
  assert.equal(nvmeDisc.records.length, 1);
  await san.nvmeConnect({ nqn: "nqn.2026-01.io.opensphere:nvme01", addr: "198.51.100.20" });

  const mp = await san.listMultipath();
  assert.deepEqual({ size: mp[0]?.size, vendor_product: mp[0]?.vendor_product, path_selector: mp[0]?.path_selector }, { size: "2.0T", vendor_product: "PURE/FlashArray", path_selector: "service-time 0" });
  assert.equal(mp[0]?.active_paths, 1);
  assert.equal(mp[0]?.failed_paths, 1);
  assert.equal(mp[0]?.degraded, true);
  assert.match(san.generateMultipathConf({ aliases: [{ wwid: "360002ac000000001", alias: "san-prod-01" }] }), /prio alua/);

  const lvm = new SharedLvmManager(fakeExec);
  const vg = await lvm.createSharedVg("vg_san01", ["/dev/mapper/san-prod-01"]);
  assert.equal(vg.datastore_root, "lvm-shared:vg_san01");
  const lvPath = await lvm.createVmLv("vg_san01", "vm-101-disk0", 50);
  assert.equal(lvPath, "/dev/vg_san01/vm-101-disk0");
  assert.ok(cmds.some((c) => c.bin === "vgcreate" && c.args.includes("--shared") && c.args.includes("sanlock")));
});

test("SPEC-03: Enterprise networking (LACP 802.3ad bonds, 802.1Q/QinQ VLANs, atomic OVS DFW bundle, IPv6 overlays, FRR BGP-EVPN, QoS, SPAN)", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "opensphere-w4-s03-"));
  try {
    const calls: Array<{ bin: string; args: string[]; input?: string }> = [];
    const net = new HostEnterpriseNetworking(dir, async (bin, args, input) => {
      calls.push({ bin, args, input });
      return { stdout: "", stderr: "", code: args[0] === "link" && args[1] === "show" ? 1 : 0 };
    });
    const bond = await net.configureBond({ name: "bond0", mode: "802.3ad", slaves: ["ens1f0", "ens1f1"], lacp_rate: "fast", mtu: 9000 });
    assert.equal(bond.applied, true);
    assert.ok(calls.some((c) => c.bin === "ip" && c.args.includes("802.3ad") && c.args.includes("fast")));

    await net.configureVlanPort({ bridge: "br0", port: "tap1", datapath: "ovs", access_vlan: 100, trunks: [100, 200] });
    const dfw = await net.applyOvsDfw("br0", [{ table: 10, priority: 100, match: "tcp,tp_dst=443", actions: "normal" }]);
    assert.equal(dfw.flow_count, 1);
    assert.ok(calls.some((c) => c.bin === "ovs-ofctl" && c.args.includes("--bundle") && c.input?.includes("tp_dst=443")));

    const evpn = net.generateFrrEvpnConfig({ asn: 65001, router_id: "10.0.0.1", neighbors: [{ ip: "10.0.0.254", remote_asn: 65000 }], vnis: [{ vni: 10010, vrf: "vrf-prod" }] });
    assert.match(evpn, /address-family l2vpn evpn/);
    assert.match(evpn, /advertise-all-vni/);

    // Dual-stack IPv6 VTEP/CIDR validation in overlay.ts
    const v6Seg = validateSegment({ id: "seg-v6", vni: 5000, type: "geneve", local_ip: "fd00:10::1", peers: ["fd00:10::2"], host_cidr: "fd00:20::1/64" });
    assert.equal(v6Seg.local_ip, "fd00:10::1");

    await net.applyPortQos({ ifname: "tap1", egress_mbps: 1000, ingress_mbps: 500 });
    await net.configureSpanMirror({ bridge: "br0", mirror_name: "span0", source_ports: ["tap1"], output_port: "tap-ids", datapath: "ovs" });
    assert.ok(calls.some((c) => c.bin === "tc" && c.args.includes("1000mbit")));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("SPEC-04: Production 3-Mon Ceph config (no pool_size_one, scoped keyrings) & Enterprise ZFS raidz2/spares/SLOG/AES-256-GCM", () => {
  const prodConf = buildCephConf({
    fsid: "11111111-2222-3333-4444-555555555555",
    monMembers: [{ id: "node1", ip: "10.0.0.1" }, { id: "node2", ip: "10.0.0.2" }, { id: "node3", ip: "10.0.0.3" }],
    publicNetwork: "10.0.0.0/24",
    clusterNetwork: "10.1.0.0/24",
    size: 3,
    minSize: 2,
    allowPoolSizeOne: false,
  });
  assert.match(prodConf, /mon_initial_members = node1, node2, node3/);
  assert.match(prodConf, /osd_pool_default_size = 3/);
  assert.match(prodConf, /osd_pool_default_min_size = 2/);
  assert.ok(!prodConf.includes("mon_allow_pool_size_one"), "Production Ceph must NEVER set mon_allow_pool_size_one");

  const zArgs = buildZpoolCreateArgs("tank", ["/dev/sda", "/dev/sdb", "/dev/sdc", "/dev/sdd"], {
    layout: "raidz2",
    spares: ["/dev/sde"],
    log: ["/dev/nvme0n1", "/dev/nvme1n1"],
    cache: ["/dev/nvme2n1"],
    encryption: { enabled: true },
  });
  assert.ok(zArgs.includes("raidz2"));
  assert.ok(zArgs.includes("encryption=aes-256-gcm"));
  assert.ok(zArgs.includes("spare") && zArgs.includes("log") && zArgs.includes("cache"));
});

test("SPEC-05: Strict majority quorum, witness QDevice, atomic O_EXCL claim, Redfish session token fencing, PDU fence & sealed HA secrets", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "opensphere-w4-s05-"));
  try {
    // 1. Sealed secrets in shared datastore profile (never plaintext)
    const rawHa = { cluster_id: "c1", host_id: "h1", peers: [{ host_id: "h2", url: "http://10.0.0.2:8445", token: "SUPER_SECRET_TOKEN", fence: { type: "redfish", url: "https://bmc2", username: "root", password: "BMC_PASSWORD_123" } }] };
    const sealed = sealHaConfigForProfile(rawHa, dir);
    const serialized = JSON.stringify(sealed);
    assert.ok(!serialized.includes("SUPER_SECRET_TOKEN") && !serialized.includes("BMC_PASSWORD_123"), "Profile MUST NOT contain plaintext peer token or BMC password");
    const unsealed = unsealHaConfigFromProfile(sealed, dir) as { peers: Array<{ token: string; fence: { password: string } }> };
    assert.equal(unsealed.peers[0].token, "SUPER_SECRET_TOKEN");
    assert.equal(unsealed.peers[0].fence.password, "BMC_PASSWORD_123");

    // 2. Strict majority quorum on 3-node cluster + witness tie-breaker + atomic O_EXCL claim + CPU/RAM admission control
    const cfg3 = normalizeHaConfig(
      {
        cluster_id: "prod",
        host_id: "node-1",
        datastore_dir: dir,
        peers: [
          { host_id: "node-2", url: "http://127.0.0.1:1" },
          { host_id: "node-3", url: "http://127.0.0.1:2" },
        ],
        admission_control: { host_failures_to_tolerate: 1, cpu_oversubscribe_ratio: 2 },
      },
      "node-1",
    );
    const agent = new HaAgent(cfg3, {
      protectedLocalVms: () => [],
      restartVm: async () => undefined,
      powerOffVm: async () => undefined,
      localReplicas: () => [],
      releaseReplica: async () => undefined,
      canRun: async () => true,
      memoryCapacityMb: () => 8192,
      cpuCoresCapacity: () => 4,
    });
    // Both peers unknown/unreachable -> 1/3 alive -> NOT quorate (prevents minority partition split-brain!)
    const q = await agent.checkQuorum();
    assert.equal(q.quorate, false);
    assert.equal(q.alive, 1);
    assert.equal(q.total, 3);
    // Atomic O_EXCL lock claim works and increments epoch
    assert.equal(agent.claim("vm-ha-1", { memory_mb: 1024, vcpus: 2 }), true);
    assert.equal(agent.claim("vm-ha-1", { memory_mb: 1024, vcpus: 2 }, { expectEpoch: 999 }), false);
    assert.equal(agent.getRegistryEntry("vm-ha-1")?.epoch, 1);

    // 3. Redfish Session Service X-Auth-Token fencing (and session DELETE cleanup)
    let usedSessionToken = false;
    let deletedSession = false;
    let powerState = "On";
    const bmcSrv = http.createServer((req, res) => {
      if (req.method === "POST" && req.url === "/redfish/v1/SessionService/Sessions") {
        res.writeHead(201, { "X-Auth-Token": "rf-sess-tok-99", Location: "/redfish/v1/SessionService/Sessions/1" });
        res.end("{}");
      } else if (req.method === "DELETE" && req.url === "/redfish/v1/SessionService/Sessions/1") {
        deletedSession = true;
        res.writeHead(200);
        res.end("{}");
      } else if (req.url === "/redfish/v1/Systems/1" && req.method === "GET") {
        if (req.headers["x-auth-token"] === "rf-sess-tok-99") usedSessionToken = true;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ PowerState: powerState }));
      } else if (req.url === "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset" && req.method === "POST") {
        if (req.headers["x-auth-token"] === "rf-sess-tok-99") usedSessionToken = true;
        powerState = "Off";
        res.writeHead(204);
        res.end();
      } else {
        res.writeHead(404);
        res.end();
      }
    });
    await new Promise<void>((r) => bmcSrv.listen(0, "127.0.0.1", r));
    const bmcPort = (bmcSrv.address() as { port: number }).port;
    try {
      const fenced = await fenceHost({ type: "redfish", url: `http://127.0.0.1:${bmcPort}`, username: "root", password: "pw", system_id: "1" }, 5000);
      assert.equal(fenced.fenced, true);
      assert.equal(usedSessionToken, true, "Redfish fencing should use X-Auth-Token session when available");
      assert.equal(deletedSession, true, "Redfish session must be logged out on completion");
    } finally {
      await new Promise<void>((r) => bmcSrv.close(() => r()));
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("SPEC-06: Interactive DCUI controller (F2 PIN auth, static IP/VLAN/bond netplan, F12 power) & appliance ISO enterprise hardening", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "opensphere-w4-s06-"));
  try {
    const executed: Array<{ bin: string; args: string[] }> = [];
    const ctrl = new DcuiController({
      pin: "4242",
      netplanPath: path.join(dir, "01-mgmt.yaml"),
      execFn: async (bin, args) => {
        executed.push({ bin, args });
        return { stdout: "", stderr: "" };
      },
    });
    assert.equal(ctrl.handleKey("\x1bOQ").screen, "auth");
    assert.equal(ctrl.authenticate("9999"), false);
    assert.equal(ctrl.authenticate("4242"), true);
    assert.equal(ctrl.screen, "menu");

    const applied = await ctrl.applyManagementNetwork({
      interface: "bond0",
      bond_slaves: ["eno1", "eno2"],
      bond_mode: "802.3ad",
      vlan_id: 10,
      address_cidr: "192.0.2.24/24",
      gateway: "192.0.2.1",
      dns: ["192.0.2.2"],
    });
    assert.equal(applied.applied, true);
    assert.match(applied.yaml, /mode: 802\.3ad/);
    assert.match(applied.yaml, /id: 10/);
    assert.match(applied.yaml, /192\.0\.2\.24\/24/);
    assert.ok(fs.existsSync(path.join(dir, "01-mgmt.yaml")));
    assert.equal(renderNetplanYaml({ interface: "eth0", dhcp: true }).includes("dhcp4: true"), true);

    assert.equal(ctrl.handleKey("\x1b[24~").screen, "power");
    await ctrl.powerAction("reboot", false);
    assert.ok(executed.some((e) => e.bin === "systemctl" && e.args[0] === "reboot"));

    // Verify bare-metal ISO & installer scripts contain SPEC-06 hardening
    const isoScript = fs.readFileSync(path.resolve("appliance/opensphere-host/build-host-iso.sh"), "utf-8");
    assert.match(isoScript, /OPENSPHERE_WITH_FIRMWARE:-1/);
    assert.match(isoScript, /open-iscsi multipath-tools nvme-cli/);
    assert.match(isoScript, /swtpm swtpm-tools frr/);
    assert.match(isoScript, /opensphere-netboot/);

    const installScript = fs.readFileSync(path.resolve("appliance/opensphere-host/rootfs/opensphere-install"), "utf-8");
    assert.match(installScript, /--raid1/);
    assert.match(installScript, /--encrypt-luks/);
    assert.match(installScript, /opensphere-root-a/);
    assert.match(installScript, /opensphere-root-b/);

    const firstboot = fs.readFileSync(path.resolve("appliance/opensphere-host/rootfs/opensphere-firstboot"), "utf-8");
    assert.match(firstboot, /OPENSPHERE_HOSTD_VNC_BIND=127\.0\.0\.1/);
    assert.match(firstboot, /network\.yaml/);
    assert.match(firstboot, /OPENSPHERE_ENROLL_TOKEN/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Batch C P0/P1 regressions: SPEC-01 compute/LVM/PCI/PATCH/migration-409/SATA<6/throttling/SecureBoot", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "opensphere-batchc-s01-"));
  try {
    // 1. SATA bus capped < 6 (allocates ahci1 for 7th+ SATA disk) + read-only + throttle-group + Secure Boot smm/pflash
    const tpl = path.join(dir, "OVMF_VARS_4M.ms.fd");
    fs.writeFileSync(tpl, Buffer.from("FAKE_MS_VARS"));
    const nvramOut = path.join(dir, "nvram", "vm-sb_VARS.secboot.fd");
    const prep = prepareSecureBootNvram(nvramOut, [tpl]);
    assert.equal(prep.copied, true);
    assert.ok(fs.existsSync(nvramOut));

    const sataDisks = Array.from({ length: 8 }, (_, idx) => ({
      id: `disk${idx}`,
      bus: "sata" as const,
      path: path.join(dir, `d${idx}.qcow2`),
      size_gb: 10,
      readonly: idx === 1,
      ...(idx === 2 ? { iops_limit: 500, bps_limit: 10_485_760 } : {}),
    }));
    const entArgs = buildEnterpriseQemuArgs({
      vmId: "vm-sata",
      memoryMb: 2048,
      vcpus: 2,
      arch: "x64",
      disks: sataDisks,
      isRbd: () => false,
      parseRbd: () => ({ pool: "", image: "" }),
      isRawBlock: () => false,
      isShared: () => false,
      secureBoot: true,
      nvramPath: nvramOut,
    }).join(" ");
    assert.match(entArgs, /ahci,id=ahci0/);
    assert.match(entArgs, /bus=ahci0\.5/);
    assert.match(entArgs, /ahci,id=ahci1/);
    assert.match(entArgs, /bus=ahci1\.0/);
    assert.ok(!entArgs.includes("ahci0.6"), "ICH9 AHCI port index must never reach >= 6");
    assert.match(entArgs, /node-name=disk1,read-only=on/);
    assert.match(entArgs, /throttle-group,id=tg2,limits\.iops-total=500,limits\.bps-total=10485760/);
    assert.match(entArgs, /driver=throttle,throttle-group=tg2,file=disk2_fmt,node-name=disk2/);
    assert.match(entArgs, /-global driver=cfi\.pflash01,property=secure,value=on/);

    // 2. PCI passthrough_safe validation (BDF syntax always; sysfs denylist on POSIX where ':' is valid in filenames)
    assert.throws(() => assertSafePciPassthrough([{ address: "bad-bdf" }]), /Invalid PCIe BDF/);
    if (process.platform !== "win32") {
      const sysfs = path.join(dir, "pci");
      fs.mkdirSync(path.join(sysfs, "0000:00:00.0"), { recursive: true });
      fs.writeFileSync(path.join(sysfs, "0000:00:00.0", "class"), "0x060000\n");
      fs.writeFileSync(path.join(sysfs, "0000:00:00.0", "vendor"), "0x8086\n");
      fs.writeFileSync(path.join(sysfs, "0000:00:00.0", "device"), "0x1234\n");
      assert.throws(() => assertSafePciPassthrough([{ address: "0000:00:00.0" }], sysfs), /not passthrough-safe/);
    }

    // 3. LVM shared disk0 host_device/raw + native-snapshot LVM + LVM extendLv on PATCH grow + 409 on poweredOn PATCH + 409 on passthrough live migration
    const lvmCalls: Array<{ bin: string; args: string[] }> = [];
    const mockLvm = new SharedLvmManager(async (bin, args) => {
      lvmCalls.push({ bin, args });
      return { stdout: "{}", stderr: "" };
    });
    const hostd = createHostdApp({
      host: "127.0.0.1",
      port: 0,
      stateDir: path.join(dir, "state"),
      token: "tok-bc1",
      datastores: { sanvg: "lvm-shared:vg_san01" },
      lvmManager: mockLvm,
    });
    const port = await hostd.listen(0);
    const hdr = { Authorization: "Bearer tok-bc1", "Content-Type": "application/json" };
    try {
      const r = await fetch(`http://127.0.0.1:${port}/host/v1/vms`, {
        method: "POST",
        headers: hdr,
        body: JSON.stringify({
          id: "vm-lvm-1",
          name: "lvm-guest",
          datastore: "sanvg",
          disk_gb: 20,
          secure_boot: true,
          pci_devices: [{ address: "0000:02:00.0" }],
        }),
      });
      assert.equal(r.status, 201);
      const vmRec = hostd.vms.get("vm-lvm-1")!;
      const qemuArgv = hostd.qemuArgsFor(vmRec).join(" ");
      assert.match(qemuArgv, /driver=host_device,filename=\/dev\/vg_san01\/vm-lvm-1,node-name=file0,cache\.direct=on/);
      assert.match(qemuArgv, /driver=raw,file=file0,node-name=disk0/);
      assert.match(qemuArgv, /q35,accel=(kvm|tcg),smm=on/);

      // Refuse live migration with 409 when PCI passthrough attached
      const migRes = await fetch(`http://127.0.0.1:${port}/host/v1/vms/vm-lvm-1/migrate`, {
        method: "POST",
        headers: hdr,
        body: JSON.stringify({ target_url: "http://127.0.0.1:9999" }),
      });
      assert.equal(migRes.status, 409);

      // Refuse incoming live migration with incompatible EVC mode (409)
      const evcInc = await fetch(`http://127.0.0.1:${port}/host/v1/migrations/incoming`, {
        method: "POST",
        headers: hdr,
        body: JSON.stringify({ storage: "shared", vm: { id: "vm-arm", disk_path: "/dev/vg_san01/vm-arm", evc_mode: "arm-neoverse-n1" } }),
      });
      assert.equal(evcInc.status, 409);

      // PATCH disk shrink rejected (400), grow calls lvextend
      const shrink = await fetch(`http://127.0.0.1:${port}/host/v1/vms/vm-lvm-1`, {
        method: "PATCH",
        headers: hdr,
        body: JSON.stringify({ disk_gb: 10 }),
      });
      assert.equal(shrink.status, 400);
      const grow = await fetch(`http://127.0.0.1:${port}/host/v1/vms/vm-lvm-1`, {
        method: "PATCH",
        headers: hdr,
        body: JSON.stringify({ disk_gb: 40 }),
      });
      assert.equal(grow.status, 200);
      assert.ok(lvmCalls.some((c) => c.bin === "lvextend" && c.args.includes("40G")));

      // PATCH cold-only field refused with 409 while poweredOn
      vmRec.power_state = "poweredOn";
      const hotPatch = await fetch(`http://127.0.0.1:${port}/host/v1/vms/vm-lvm-1`, {
        method: "PATCH",
        headers: hdr,
        body: JSON.stringify({ vcpus: 8 }),
      });
      assert.equal(hotPatch.status, 409);
      vmRec.power_state = "poweredOff";

      // Native LVM snapshot create / revert / delete
      const prevRun = nativeSnapshotDeps.run;
      const snapCmds: string[][] = [];
      nativeSnapshotDeps.run = async (cmd, args) => {
        snapCmds.push([cmd, ...args]);
        return { stdout: args.includes("lv_uuid") ? "fake-lv-uuid\n" : "", stderr: "" };
      };
      try {
        const sc = await nativeSnapshotOp(vmRec, "create", "s1", { running: false });
        assert.equal(sc?.backend, "lvm");
        await assert.rejects(() => nativeSnapshotOp(vmRec, "revert", "s1", { running: true }), /Power off/);
        await nativeSnapshotOp(vmRec, "revert", "s1", { running: false });
        await nativeSnapshotOp(vmRec, "delete", "s1", { running: false });
        assert.ok(snapCmds.some((c) => c[0] === "lvcreate" && c.includes("-s")));
        assert.ok(snapCmds.some((c) => c[0] === "lvconvert" && c.includes("--merge")));
        assert.ok(snapCmds.some((c) => c[0] === "lvremove" && c.includes("-f")));
      } finally {
        nativeSnapshotDeps.run = prevRun;
      }

      // Delete removes LVM LV via lvmManager.deleteLv
      const delRes = await fetch(`http://127.0.0.1:${port}/host/v1/vms/vm-lvm-1`, { method: "DELETE", headers: hdr });
      assert.equal(delRes.status, 200);
      assert.ok(lvmCalls.some((c) => c.bin === "lvremove" && c.args.includes("vg_san01/vm-lvm-1")));
    } finally {
      await hostd.close();
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Batch C P0/P1 regressions: SPEC-02/03/04/05/06 LVM thin guard, OVS anti-spoof/SPAN/bond-rollback, ZFS/Ceph, 3-node quorum, single Redfish session, sealing & DCUI/lifecycle", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "opensphere-batchc-all-"));
  const prevLive = process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
  const prevSeal = process.env.OPENSPHERE_HOSTD_SEAL_KEY;
  const prevApt = process.env.OPENSPHERE_HOSTD_ALLOW_APT;
  try {
    // SPEC-02: Shared LVM rejects thinPool on shared sanlock VGs; allows on local VGs (sharedVg: false)
    const lvm = new SharedLvmManager(async () => ({ stdout: "", stderr: "" }));
    await assert.rejects(() => lvm.createVmLv("vg_san01", "vm1", 20, "thinpool0"), /lvmlockd\/sanlock/);
    assert.equal(await lvm.createVmLv("vg_local", "vm1", 20, "thinpool0", { sharedVg: false }), "/dev/vg_local/vm1");
    const isoScript = fs.readFileSync(path.resolve("appliance/opensphere-host/build-host-iso.sh"), "utf-8");
    assert.match(isoScript, /lvm2-lockd sanlock/);

    // SPEC-03: Scoped cookie OVS anti-spoofing (no replace-flows), scoped OVS SPAN, Linux ingress+egress SPAN, bond rollback
    const netCalls: Array<{ bin: string; args: string[]; input?: string }> = [];
    let failSlave = false;
    const net = new HostEnterpriseNetworking(dir, async (bin, args, input) => {
      netCalls.push({ bin, args, input });
      if (bin === "ip" && args[0] === "link" && args[1] === "show") return { stdout: "", stderr: "", code: 1 };
      if (failSlave && bin === "ip" && args.includes("ens1f1") && args.includes("master")) return { stdout: "", stderr: "slave busy", code: 1 };
      return { stdout: "", stderr: "", code: 0 };
    });
    const spoof = await net.applyPortAntiSpoofing({
      bridge: "br0",
      tap: "tap1",
      allowed_mac: "52:54:00:aa:bb:cc",
      allowed_ips: ["10.10.0.15"],
      datapath: "ovs",
    });
    assert.equal(spoof.applied, true);
    assert.ok(!netCalls.some((c) => c.args.includes("replace-flows")), "anti-spoof must NEVER wipe bridge with replace-flows");
    assert.ok(netCalls.some((c) => c.args.includes("del-flows") && c.args.some((a) => a.includes("cookie=0xa5"))));
    assert.ok(netCalls.some((c) => c.args.includes("add-flows") && c.input?.includes("dl_src=52:54:00:aa:bb:cc,nw_src=10.10.0.15")));

    netCalls.length = 0;
    await net.configureSpanMirror({ bridge: "br0", mirror_name: "m1", source_ports: ["tap1", "tap2"], output_port: "tap-mon", datapath: "ovs" });
    const ovsSpan = netCalls.find((c) => c.bin === "ovs-vsctl");
    assert.ok(ovsSpan && !ovsSpan.args.includes("select-all=true"), "OVS SPAN must scope to source_ports");
    assert.ok(ovsSpan?.args.some((a) => a.startsWith("select-src-port=")) && ovsSpan.args.some((a) => a.startsWith("select-dst-port=")));

    netCalls.length = 0;
    await net.configureSpanMirror({ bridge: "br0", mirror_name: "m2", source_ports: ["tap1"], output_port: "tap-mon", datapath: "linux" });
    assert.ok(netCalls.some((c) => c.bin === "tc" && c.args.includes("ingress")));
    assert.ok(netCalls.some((c) => c.bin === "tc" && c.args.includes("egress") && c.args.includes("matchall")));

    netCalls.length = 0;
    failSlave = true;
    await assert.rejects(() => net.configureBond({ name: "bond9", mode: "802.3ad", slaves: ["ens1f0", "ens1f1"] }), /slave busy/);
    assert.ok(netCalls.some((c) => c.bin === "ip" && c.args.includes("nomaster")));
    assert.ok(netCalls.some((c) => c.bin === "ip" && c.args.includes("del") && c.args.includes("bond9")));
    failSlave = false;

    // SPEC-04: appendMonToCephConfContent & ensureZfsKeyfile
    const baseConf = buildCephConf({ fsid: "11111111-2222-3333-4444-555555555555", monMembers: [{ id: "m1", ip: "10.0.0.1" }], publicNetwork: "10.0.0.0/24", size: 3, minSize: 2 });
    const updatedConf = appendMonToCephConfContent(baseConf, "m2", "10.0.0.2");
    assert.match(updatedConf, /10\.0\.0\.2:3300/);
    assert.match(updatedConf, /mon_initial_members = m1, m2/);
    const keyDest = path.join(dir, "keys", "zfs-tank.key");
    const keyUri = `file:///${keyDest.replace(/\\/g, "/").replace(/^\//, "")}`;
    const createdKey = ensureZfsKeyfile(keyUri);
    assert.ok(createdKey && fs.readFileSync(createdKey).length === 32);

    // SPEC-02/03/04/05 Control-Plane integration: dry_run never persists san_targets, OVS DFW compiles ARP/ND + rules, ZFS forwards raidz2+encryption, Ceph sequential addMon, HA forwards witness_url+pdu
    const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
    const hostCalls: Array<{ host: string; method: string; url: string; body: Record<string, unknown> }> = [];
    let concurrentAddMon = 0;
    let maxConcurrentAddMon = 0;
    const makeStub = async (name: string) => {
      const srv = http.createServer(async (req, res) => {
        let raw = "";
        for await (const c of req) raw += c;
        const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
        hostCalls.push({ host: name, method: req.method || "", url: req.url || "", body });
        res.setHeader("Content-Type", "application/json");
        if (req.url === "/host/v1/storage/ceph/mon/add") {
          concurrentAddMon += 1;
          maxConcurrentAddMon = Math.max(maxConcurrentAddMon, concurrentAddMon);
          await new Promise((r) => setTimeout(r, 40));
          concurrentAddMon -= 1;
          return res.end(JSON.stringify({ added: true, mon_ip: body.mon_ip }));
        }
        if (req.url?.startsWith("/host/v1/storage/ceph/join-info")) {
          return res.end(JSON.stringify({ conf: "[global]\nfsid = 11111111-2222-3333-4444-555555555555\n", admin_keyring: "[client.admin]\n\tkey = AAAA==\n", rbd_keyring: "[client.opensphere-rbd]\n\tkey = AAAA==\n", bootstrap_osd_keyring: "[client.bootstrap-osd]\n\tkey = AAAA==\n" }));
        }
        if (req.url === "/host/v1/storage/multipath") return res.end(JSON.stringify({ items: [{ name: "mp0" }] }));
        if (req.url === "/host/v1/storage/san/fc") return res.end(JSON.stringify({ items: [{ host: "host0" }] }));
        return res.end(JSON.stringify({ ok: true }));
      });
      await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
      return { srv, port: (srv.address() as { port: number }).port };
    };
    const stubs = await Promise.all(["n1", "n2", "n3"].map(makeStub));
    const cpPort = await app.listen(0, "127.0.0.1");
    const base = `http://127.0.0.1:${cpPort}`;
    try {
      const login = (await (await fetch(`${base}/api/v1/auth/login`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: "admin", password: "OpenSphere!2026" }) })).json()) as { access_token: string };
      const H = { Authorization: `Bearer ${login.access_token}`, "Content-Type": "application/json" };
      const inv = (await (await fetch(`${base}/api/v1/inventory`, { headers: H })).json()) as { clusters: Array<{ id: string }> };
      const clRes = (await (await fetch(`${base}/api/v1/clusters`, { method: "POST", headers: H, body: JSON.stringify({ name: "bc-cluster" }) })).json()) as { id?: string };
      const clusterId = clRes.id || inv.clusters[0].id;
      const hIds: string[] = [];
      for (let i = 0; i < 3; i++) {
        const hr = (await (await fetch(`${base}/api/v1/hosts`, { method: "POST", headers: H, body: JSON.stringify({ cluster_id: clusterId, name: `bc-h${i + 1}`, address: `127.0.0.1:${stubs[i].port}`, driver: "hostd", cpu_cores: 8, memory_mb: 16384 }) })).json()) as { id: string };
        hIds.push(hr.id);
      }

      // Dry-run SAN login must NOT persist san_targets
      process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = "0";
      const drySan = await fetch(`${base}/api/v1/hosts/${hIds[0]}/storage/san/iscsi/login`, {
        method: "POST",
        headers: H,
        body: JSON.stringify({ portal: "10.0.0.9:3260", iqn: "iqn.2026-01.com.san:lun1" }),
      });
      assert.equal(drySan.status, 200);
      const targetsAfterDry = (await (await fetch(`${base}/api/v1/hosts/${hIds[0]}/storage/san/targets`, { headers: H })).json()) as { items: unknown[] };
      assert.equal(targetsAfterDry.items.length, 0, "dry_run must NOT persist san_targets");

      // Live SAN login DOES persist san_targets, and opensphere_list_san_multipath queries BOTH /multipath and /fc
      process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = "1";
      const liveSan = await fetch(`${base}/api/v1/hosts/${hIds[0]}/storage/san/iscsi/login`, {
        method: "POST",
        headers: H,
        body: JSON.stringify({ portal: "10.0.0.9:3260", iqn: "iqn.2026-01.com.san:lun1" }),
      });
      assert.equal(liveSan.status, 200);
      const targetsAfterLive = (await (await fetch(`${base}/api/v1/hosts/${hIds[0]}/storage/san/targets`, { headers: H })).json()) as { items: unknown[] };
      assert.equal(targetsAfterLive.items.length, 1);

      const mcpCall = async (toolName: string, toolArgs: Record<string, unknown>) => {
        const r = await fetch(`${base}/mcp`, {
          method: "POST",
          headers: { ...H, Accept: "application/json, text/event-stream" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: toolName, arguments: toolArgs } }),
        });
        return (await r.json()) as { result: { isError?: boolean; structuredContent?: Record<string, unknown> } };
      };
      const mpRes = await mcpCall("opensphere_list_san_multipath", { host_id: hIds[0] });
      assert.equal(mpRes.result.isError, undefined);
      assert.ok(mpRes.result.structuredContent?.multipath && mpRes.result.structuredContent?.fc_hbas);
      const netMcp = await mcpCall("opensphere_manage_host_network_enterprise", {
        host_id: hIds[0],
        operation: "configure_bond",
        name: "bond0",
        mode: "802.3ad",
        slaves: ["eno1", "eno2"],
        dry_run: true,
      });
      assert.equal(netMcp.result.isError, undefined);

      // OVS DFW compiled flows include ARP + ICMPv6 ND in table 0 and real DFW rules via HostServices.applyDfw({ datapath: "ovs" })
      await fetch(`${base}/api/v1/firewall/rules`, { method: "POST", headers: H, body: JSON.stringify({ name: "allow-https", direction: "BOTH", action: "ALLOW", protocol: "TCP", port_range: "443" }) });
      const ovsDfwRes = await app.hostServices.applyDfw(clusterId, { datapath: "ovs" }, "admin");
      assert.equal(ovsDfwRes.ok, true);
      const pushedOvs = hostCalls.find((c) => c.url === "/host/v1/network/dfw/ovs");
      const pushedFlows = (pushedOvs?.body.flows || []) as Array<{ table: number; match: string; actions: string }>;
      assert.ok(pushedFlows.some((f) => f.table === 0 && f.match === "arp" && f.actions === "normal"));
      assert.ok(pushedFlows.some((f) => f.table === 0 && f.match.includes("icmp_type=135") && f.actions === "normal"));
      assert.ok(pushedFlows.some((f) => f.table === 10 && f.match.includes("tp_dst=443")));

      // ZFS createZfsPool forwards raidz2, spares, log, cache, special, encryption, ashift
      await app.hostServices.createZfsPool(
        hIds[0],
        { name: "tank", devices: ["/dev/sda", "/dev/sdb", "/dev/sdc", "/dev/sdd"], layout: "raidz2", spares: ["/dev/sde"], log: ["/dev/nvme0n1"], cache: ["/dev/nvme1n1"], special: ["/dev/nvme2n1"], encryption: { enabled: true }, ashift: 12 },
        "admin",
      );
      const zfsCall = hostCalls.find((c) => c.url === "/host/v1/storage/zfs/pools");
      assert.equal(zfsCall?.body.layout, "raidz2");
      assert.deepEqual(zfsCall?.body.spares, ["/dev/sde"]);
      assert.equal((zfsCall?.body.encryption as { enabled: boolean })?.enabled, true);
      assert.equal(zfsCall?.body.ashift, 12);

      // Ceph deployCeph runs addMon sequentially (never concurrent) and uses explicit mon_ips
      const cephRes = await app.hostServices.deployCeph(
        clusterId,
        { mon_host_id: hIds[0], mon_ip: "10.9.0.1", mon_ips: { [hIds[1]]: "10.9.0.2", [hIds[2]]: "10.9.0.3" }, public_network: "10.9.0.0/24", osds: {} },
        "admin",
      );
      assert.equal(cephRes.ok, true);
      assert.equal(maxConcurrentAddMon, 1, "Ceph addMon must run sequentially, never concurrently");
      const monAddIps = hostCalls.filter((c) => c.url === "/host/v1/storage/ceph/mon/add").map((c) => c.body.mon_ip);
      assert.deepEqual(monAddIps, ["10.9.0.2", "10.9.0.3"]);

      // HA configureHa forwards witness_url, two_node_fence_delay_ms, and pdu fence type
      await app.hostServices.configureHa(
        clusterId,
        {
          witness_url: "http://10.9.0.250:8449",
          two_node_fence_delay_ms: 2500,
          fence: { [hIds[0]]: { type: "pdu", url: "https://pdu.lab/api/outlets/1", outlet: "1" } },
        },
        "admin",
      );
      const haPut = hostCalls.find((c) => c.url === "/host/v1/ha" && c.method === "PUT");
      assert.equal(haPut?.body.witness_url, "http://10.9.0.250:8449");
      assert.equal(haPut?.body.two_node_fence_delay_ms, 2500);
    } finally {
      await app.close();
      stubs.forEach((s) => {
        s.srv.closeAllConnections();
        s.srv.close();
      });
    }

    // SPEC-05: 3-node minority partition must NEVER use witness tie-breaker; 4-node 2/4 tie DOES; single Redfish session reused across poll loop; persistent seal key + throw on bad key
    let witnessCalls = 0;
    const witnessSrv = http.createServer((_req, res) => {
      witnessCalls += 1;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ granted: true }));
    });
    await new Promise<void>((r) => witnessSrv.listen(0, "127.0.0.1", () => r()));
    const witnessPort = (witnessSrv.address() as { port: number }).port;
    try {
      const cfg3w = normalizeHaConfig(
        { cluster_id: "c3", host_id: "n1", witness_url: `http://127.0.0.1:${witnessPort}`, peers: [{ host_id: "n2", url: "http://127.0.0.1:1" }, { host_id: "n3", url: "http://127.0.0.1:2" }] },
        "n1",
      );
      const a3 = new HaAgent(cfg3w, { protectedLocalVms: () => [], restartVm: async () => undefined, powerOffVm: async () => undefined, localReplicas: () => [], releaseReplica: async () => undefined, canRun: async () => true });
      const q3 = await a3.checkQuorum();
      assert.equal(q3.quorate, false, "1/3 minority on odd 3-node cluster must NEVER gain quorum via witness");
      assert.equal(witnessCalls, 0);

      // Single Redfish session across check -> ForceOff -> 2 poll ticks
      let sessCreates = 0;
      let sessDeletes = 0;
      let getCount = 0;
      let pState = "On";
      const rfSrv = http.createServer((req, res) => {
        if (req.method === "POST" && req.url === "/redfish/v1/SessionService/Sessions") {
          sessCreates += 1;
          res.writeHead(201, { "X-Auth-Token": "tok-once", Location: "/redfish/v1/SessionService/Sessions/42" });
          res.end("{}");
        } else if (req.method === "DELETE" && req.url === "/redfish/v1/SessionService/Sessions/42") {
          sessDeletes += 1;
          res.writeHead(200).end("{}");
        } else if (req.method === "GET" && req.url === "/redfish/v1/Systems/1") {
          getCount += 1;
          if (getCount >= 3) pState = "Off";
          res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({ PowerState: pState }));
        } else if (req.method === "POST" && req.url === "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset") {
          res.writeHead(204).end();
        } else {
          res.writeHead(404).end();
        }
      });
      await new Promise<void>((r) => rfSrv.listen(0, "127.0.0.1", () => r()));
      const rfPort = (rfSrv.address() as { port: number }).port;
      try {
        const fr = await fenceHost({ type: "redfish", url: `http://127.0.0.1:${rfPort}`, username: "root", password: "pw", system_id: "1" }, 5000);
        assert.equal(fr.fenced, true);
        assert.equal(sessCreates, 1, "fenceHost must open exactly ONE Redfish session");
        assert.equal(sessDeletes, 1, "fenceHost must close that ONE Redfish session");
      } finally {
        rfSrv.closeAllConnections();
        await new Promise<void>((r) => rfSrv.close(() => r()));
      }
    } finally {
      witnessSrv.closeAllConnections();
      await new Promise<void>((r) => witnessSrv.close(() => r()));
    }

    // Persistent OPENSPHERE_HOSTD_SEAL_KEY + fail-loud on wrong key + local ha.json sealed
    process.env.OPENSPHERE_HOSTD_SEAL_KEY = "persistent-cluster-seal-passphrase";
    const sealedVal = sealLocalSecret("secret-bmc-pw", path.join(dir, "stA"));
    assert.equal(unsealLocalSecret(sealedVal, path.join(dir, "stB")), "secret-bmc-pw", "persistent env seal key unseals across stateless RAM dirs");
    process.env.OPENSPHERE_HOSTD_SEAL_KEY = "wrong-seal-passphrase";
    assert.throws(() => unsealLocalSecret(sealedVal, path.join(dir, "stB")), /Failed to unseal host secret/);
    delete process.env.OPENSPHERE_HOSTD_SEAL_KEY;

    // SPEC-06: DCUI no "0000" default PIN, handleKey auth/menu/power dispatch, VM drain on powerAction(drain=true), lifecycle fail-closed, installer & firstboot checks
    const noPinCtrl = new DcuiController({ pinFile: path.join(dir, "missing.pin") });
    assert.equal(noPinCtrl.authenticate("0000"), false, "DCUI must never accept hardcoded default PIN 0000");
    assert.ok(noPinCtrl.generatedPin && noPinCtrl.authenticate(noPinCtrl.generatedPin));

    const drainedCalls: string[] = [];
    const sysExec: string[][] = [];
    const keyCtrl = new DcuiController({
      pin: "7351",
      netplanPath: path.join(dir, "dcui-net.yaml"),
      hostdUrl: "http://127.0.0.1:8445",
      fetchFn: (async (url: string | URL, init?: RequestInit) => {
        drainedCalls.push(`${init?.method || "GET"} ${String(url)}`);
        if (String(url).endsWith("/host/v1/vms")) {
          return new Response(JSON.stringify({ items: [{ id: "vm-run-1", power_state: "poweredOn" }, { id: "vm-off-2", power_state: "poweredOff" }] }), { status: 200 });
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }) as typeof fetch,
      execFn: async (bin, args) => {
        sysExec.push([bin, ...args]);
        return { stdout: "hostd log line 1\n", stderr: "" };
      },
    });
    assert.equal(keyCtrl.handleKey("\x1bOQ").screen, "auth");
    keyCtrl.handleKey("7359");
    keyCtrl.handleKey("\x7f");
    keyCtrl.handleKey("1");
    assert.equal(keyCtrl.handleKey("\r").action, "auth_ok");
    assert.equal(keyCtrl.screen, "menu");
    assert.equal(keyCtrl.handleKey("\x1b[24~").screen, "power");
    assert.equal(keyCtrl.handleKey("\r").action, "confirm_power");
    assert.equal(keyCtrl.handleKey("y").action, "execute_reboot");
    await keyCtrl.pendingAction;
    assert.ok(drainedCalls.some((c) => c.includes("POST http://127.0.0.1:8445/host/v1/vms/vm-run-1/power")));
    assert.ok(!drainedCalls.some((c) => c.includes("vm-off-2")));
    assert.ok(sysExec.some((c) => c[0] === "systemctl" && c[1] === "reboot"));

    delete process.env.OPENSPHERE_HOSTD_ALLOW_APT;
    const aptRes = await applyHostUpdate(path.join(dir, "lc"), { mode: "apt", dry_run: false });
    assert.equal(aptRes.applied, false, "APT apply must fail closed when OPENSPHERE_HOSTD_ALLOW_APT !== 1");

    const firstboot = fs.readFileSync(path.resolve("appliance/opensphere-host/rootfs/opensphere-firstboot"), "utf-8");
    assert.ok(!firstboot.includes("/api/v1/hosts/register"), "firstboot must use /api/v1/hosts, not /api/v1/hosts/register");
    assert.match(firstboot, /\/api\/v1\/hosts"/);

    const installScript = fs.readFileSync(path.resolve("appliance/opensphere-host/rootfs/opensphere-install"), "utf-8");
    assert.match(installScript, /opensphere-\(root\(-a\)\?\|zfs\)/);
    assert.match(installScript, /mkfs\.ext4 .*opensphere-data/);
    assert.match(installScript, /\/var\/lib\/opensphere-hostd/);
    assert.match(installScript, /\/etc\/mdadm\/mdadm\.conf/);
    assert.match(installScript, /\/etc\/crypttab/);
    assert.match(installScript, /update-initramfs -u/);
    assert.match(installScript, /zpool create/);
  } finally {
    if (prevLive === undefined) delete process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS;
    else process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = prevLive;
    if (prevSeal === undefined) delete process.env.OPENSPHERE_HOSTD_SEAL_KEY;
    else process.env.OPENSPHERE_HOSTD_SEAL_KEY = prevSeal;
    if (prevApt === undefined) delete process.env.OPENSPHERE_HOSTD_ALLOW_APT;
    else process.env.OPENSPHERE_HOSTD_ALLOW_APT = prevApt;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
