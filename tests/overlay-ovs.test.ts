/**
 * OVS overlay datapath: the exact ovs-vsctl / ip calls for a segment, its peers, a VM tap and teardown, recorded by
 * fake binaries (Linux only). Real OVS forwarding is exercised on nested hosts by appliance/lab/nest-e2e.ts.
 */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { OverlayManager, ovsTunnelName, validateSegment } from "../apps/hostd/src/overlay.js";

test("overlay: datapath is validated and defaults to linux", () => {
  assert.equal(validateSegment({ vni: 10, local_ip: "10.0.0.1" }).datapath, "linux");
  assert.equal(validateSegment({ vni: 10, local_ip: "10.0.0.1", datapath: "ovs" }).datapath, "ovs");
  assert.throws(() => validateSegment({ vni: 10, local_ip: "10.0.0.1", datapath: "dpdk" }), /datapath/);
  assert.notEqual(ovsTunnelName("vxlan", 10, "10.0.0.2"), ovsTunnelName("geneve", 10, "10.0.0.2"));
});

test("overlay: OVS segment = OVS bridge + protected tunnel port per peer; taps join as OVS ports", { skip: process.platform === "win32" && "fake binaries are shell scripts" }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "osovs-"));
  const log = path.join(dir, "calls.log");
  const fake = (name: string, body = "") => {
    const p = path.join(dir, name);
    fs.writeFileSync(p, `#!/bin/sh\necho "${name} $*" >> "${log}"\n${body}exit 0\n`, { mode: 0o755 });
    return p;
  };
  // `ip link show` fails (nothing exists yet) so taps get created; everything else succeeds
  const ip = fake("ip", 'case "$*" in "link show"*) exit 1 ;; esac\n');
  const vsctl = fake("ovs-vsctl");
  const mgr = new OverlayManager(dir, { local_ip: "10.0.0.1" }, ip, fake("bridge"), fake("nft"), vsctl);
  const calls = () => fs.readFileSync(log, "utf-8").trim().split("\n");
  try {
    await mgr.apply({ id: "web", vni: 5001, type: "geneve", datapath: "ovs", peers: ["10.0.0.1", "10.0.0.2", "10.0.0.3"], host_cidr: "10.50.1.1/24" });
    const c1 = calls();
    assert.ok(c1.includes("ovs-vsctl --may-exist add-br osb5001"));
    for (const peer of ["10.0.0.2", "10.0.0.3"]) {
      const port = ovsTunnelName("geneve", 5001, peer);
      assert.ok(
        c1.includes(`ovs-vsctl --may-exist add-port osb5001 ${port} -- set interface ${port} type=geneve options:remote_ip=${peer} options:local_ip=10.0.0.1 options:key=5001 options:dst_port=6082 -- set port ${port} protected=true`),
        `tunnel to ${peer}`,
      );
    }
    assert.ok(!c1.some((l) => l.includes("remote_ip=10.0.0.1")), "no tunnel to ourselves");
    assert.ok(c1.includes("ip addr replace 10.50.1.1/24 dev osb5001"));
    assert.ok(!c1.some((l) => l.startsWith("ip link add name osb5001")), "no Linux bridge for an OVS segment");

    // a VM tap joins the OVS bridge as a port (not `ip link set master`)
    fs.writeFileSync(log, "");
    const tap = await mgr.attachTap("web", "vm-a", 0);
    assert.ok(calls().includes(`ovs-vsctl --may-exist add-port osb5001 ${tap}`));
    assert.ok(!calls().some((l) => l.includes("master osb5001")));

    // a peer leaves: its tunnel port is removed, the other stays
    fs.writeFileSync(log, "");
    await mgr.apply({ id: "web", vni: 5001, type: "geneve", datapath: "ovs", peers: ["10.0.0.2"] });
    assert.ok(calls().includes(`ovs-vsctl --if-exists del-port osb5001 ${ovsTunnelName("geneve", 5001, "10.0.0.3")}`));

    // a Linux segment of the same type may not take the OVS segment's port (the kernel lets only one of them bind it)
    await assert.rejects(mgr.apply({ id: "lin", vni: 5002, type: "geneve", dstport: 6082, peers: ["10.0.0.2"] }), /OVS and Linux tunnels cannot share a port/);
    // defaults differ, so the default Linux Geneve segment coexists
    assert.equal(validateSegment({ vni: 5002, type: "geneve", local_ip: "10.0.0.1" }).dstport, 6081);

    // removal deletes the whole OVS bridge (ports included)
    fs.writeFileSync(log, "");
    assert.equal(await mgr.remove("web"), true);
    assert.ok(calls().includes("ovs-vsctl --if-exists del-br osb5001"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
