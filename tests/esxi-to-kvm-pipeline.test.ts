// ESXi -> KVM / hostd / Proxmox migration pipeline: argv-level assertions against a recording CommandRunner and a
// fake hostd HTTP endpoint. Nothing here touches a real ESXi, vCenter, KVM, hostd or Proxmox host.
import assert from "node:assert/strict";
import test from "node:test";
import {
  EsxiBridgeAdapter,
  type CommandRunner,
  type FetchLike,
  type HypervisorHost,
  type HypervisorVmSpec,
} from "../apps/server/src/drivers/index.js";
import { parseEsxiMigrationOptions } from "../apps/server/src/drivers/esxi-to-kvm.js";

type Call = { cmd: string; args: string[]; stdin?: string; env?: Record<string, string> };
type Json = Record<string, any>;
const PASSWORD = "Vc-Secret-Pa55";

function recorder(opts: { failOn?: (c: Call) => boolean } = {}) {
  const calls: Call[] = [];
  const runner: CommandRunner = async (cmd, args, o) => {
    const c: Call = { cmd, args: [...args], stdin: o?.stdin, env: o?.env };
    calls.push(c);
    if (opts.failOn?.(c)) return { stdout: "", stderr: "virt-v2v: error: simulated failure", code: 1 };
    return { stdout: "", stderr: "", code: 0 };
  };
  return { calls, runner };
}

/** The command a call runs on its host: the argv after `ssh ... -- <dest>`, or the call itself when local. */
function remoteArgv(c: Call): string[] {
  if (c.cmd !== "ssh") return [c.cmd, ...c.args];
  const i = c.args.indexOf("--");
  return c.args.slice(i + 2);
}
const dest = (c: Call) => c.args[c.args.indexOf("--") + 1];
const find = (calls: Call[], prog: string) => calls.find((c) => remoteArgv(c).includes(prog));

const esxi: HypervisorHost = { id: "h-esxi", name: "vc-01", address: "https://vc01.lab.local", driver: "esxi-bridge", credentials: { username: "administrator@vsphere.local", password: PASSWORD } };
const kvm: HypervisorHost = { id: "h-kvm", name: "kvm-01", address: "10.20.1.51", driver: "kvm-ssh" };
const hostd: HypervisorHost = { id: "h-hostd", name: "hostd-01", address: "http://10.20.1.61:8445", driver: "hostd" };
const pve: HypervisorHost = { id: "h-pve", name: "lab-pve1", address: "https://10.20.1.71:8006", driver: "proxmox" };
const hyperv: HypervisorHost = { id: "h-hv", name: "hv-01", address: "10.20.1.40", driver: "hyperv" };
const linuxVm: HypervisorVmSpec = { id: "vm-l1", name: "erp-db-01", guest_os: "Ubuntu 22.04 (64-bit)", vcpus: 4, memory_mb: 8192, disk_gb: 80, mac_address: "00:50:56:aa:bb:01" };
const winVm: HypervisorVmSpec = { id: "vm-w1", name: "dc-01", guest_os: "Microsoft Windows Server 2022 (64-bit)", vcpus: 2, memory_mb: 4096, disk_gb: 60, mac_address: "00:50:56:aa:bb:02" };

function assertSecretHygiene(calls: Call[], result: Json) {
  for (const c of calls) {
    assert.ok(!c.args.join(" ").includes(PASSWORD), `password in argv of ${c.cmd} ${c.args.join(" ")}`);
    assert.ok(!JSON.stringify(c.env ?? {}).includes(PASSWORD), "password in env");
  }
  assert.ok(!JSON.stringify(result).includes(PASSWORD), "password in the result/plan");
  const withPw = calls.filter((c) => c.stdin === PASSWORD);
  assert.equal(withPw.length, 1, "password is written exactly once, on stdin");
  assert.equal(remoteArgv(withPw[0]!)[0], "dd");
}

test("ESXi->KVM pipeline (kvm-ssh): passfile 0600 + -ip, qcow2 end to end, runs on the target over ssh BatchMode, MAC kept, static IP recorded", async () => {
  const { calls, runner } = recorder();
  const adapter = new EsxiBridgeAdapter(runner, (async () => new Response("{}")) as FetchLike);
  const migration = parseEsxiMigrationOptions({ static_ips: [{ mac: "00:50:56:aa:bb:01", address: "10.20.5.15", prefix: 24, gateway: "10.20.5.1", dns: ["10.20.0.10"] }] });
  const res = await adapter.executeEsxiToKvmMigration(esxi, kvm, linuxVm, { migration, startOnTarget: true });
  assert.equal(res.ok, true, res.detail);
  assert.equal(res.live_executed, true);
  assertSecretHygiene(calls, res as unknown as Json);

  for (const c of calls) {
    assert.equal(c.cmd, "ssh", `every step runs on the target host: ${c.cmd}`);
    assert.deepEqual(c.args.slice(0, 2), ["-o", "BatchMode=yes"]);
    assert.ok(c.args.includes("--"));
    assert.equal(dest(c), "10.20.1.51");
  }
  const install = find(calls, "install")!;
  const passfile = remoteArgv(install).at(-1)!;
  assert.deepEqual(remoteArgv(install), ["install", "-m", "0600", "/dev/null", passfile]);
  assert.match(passfile, /^\/var\/lib\/opensphere\/v2v-staging\/\.erp-db-01-[0-9a-f]+\.pass$/);
  assert.deepEqual(remoteArgv(calls.find((c) => c.stdin === PASSWORD)!), ["dd", `of=${passfile}`, "status=none"]);

  const v2v = remoteArgv(find(calls, "virt-v2v")!);
  assert.equal(v2v[0], "virt-v2v", "linux guests get no VIRTIO_WIN");
  assert.equal(v2v[v2v.indexOf("-ip") + 1], passfile);
  assert.equal(v2v[v2v.indexOf("-ic") + 1], "vpx://administrator%40vsphere.local@vc01.lab.local/ha-datacenter/vc01.lab.local");
  assert.equal(v2v[v2v.indexOf("-o") + 1], "local");
  assert.equal(v2v[v2v.indexOf("-of") + 1], "qcow2");
  assert.equal(v2v[v2v.indexOf("-os") + 1], "/var/lib/opensphere/v2v-staging");
  assert.equal(v2v[v2v.indexOf("--mac") + 1], "00:50:56:aa:bb:01:ip:10.20.5.15,10.20.5.1,24,10.20.0.10");
  assert.equal(v2v.at(-1), "erp-db-01");

  const conv = remoteArgv(find(calls, "qemu-img")!);
  assert.deepEqual(conv, ["qemu-img", "convert", "-f", "qcow2", "-O", "qcow2", "/var/lib/opensphere/v2v-staging/erp-db-01-sda", "/var/lib/libvirt/images/erp-db-01.qcow2"]);
  assert.equal(res.plan.target_disk_path, "/var/lib/libvirt/images/erp-db-01.qcow2");

  const define = calls.find((c) => remoteArgv(c).includes("define"))!;
  assert.deepEqual(remoteArgv(define), ["virsh", "-c", "qemu:///system", "define", "/dev/stdin"]);
  assert.match(String(define.stdin), /<mac address='00:50:56:aa:bb:01'\/>/);
  assert.match(String(define.stdin), /type='qcow2'/);
  assert.ok(calls.some((c) => remoteArgv(c).join(" ") === "virsh -c qemu:///system start erp-db-01"));
  assert.ok(!calls.some((c) => remoteArgv(c).includes("attach-disk")), "no virtio-win CD for linux");

  const last = remoteArgv(calls.at(-1)!);
  assert.deepEqual(last, ["rm", "-f", "--", passfile], "passfile removal is the final step");

  assert.deepEqual(res.plan.preserved_macs, ["00:50:56:aa:bb:01"]);
  assert.deepEqual(res.plan.network_reapply, [{ mac: "00:50:56:aa:bb:01", address: "10.20.5.15", prefix: 24, gateway: "10.20.5.1", dns: ["10.20.0.10"] }]);
  assert.equal(res.plan.target_driver, "kvm-ssh");
});

test("ESXi->KVM pipeline: the passfile is removed even when virt-v2v fails, and later steps do not run", async () => {
  const { calls, runner } = recorder({ failOn: (c) => remoteArgv(c).includes("virt-v2v") });
  const adapter = new EsxiBridgeAdapter(runner, (async () => new Response("{}")) as FetchLike);
  const res = await adapter.executeEsxiToKvmMigration(esxi, kvm, linuxVm);
  assert.equal(res.ok, false);
  assert.match(res.detail, /virt-v2v/);
  assertSecretHygiene(calls, res as unknown as Json);
  assert.ok(!find(calls, "qemu-img"), "qemu-img must not run after a failed conversion");
  const last = remoteArgv(calls.at(-1)!);
  assert.equal(last[0], "rm");
  assert.match(last.at(-1)!, /\.pass$/);
});

test("ESXi->KVM pipeline (Windows): VIRTIO_WIN for virt-v2v and a virtio-win CD-ROM on the target", async () => {
  const { calls, runner } = recorder();
  const adapter = new EsxiBridgeAdapter(runner, (async () => new Response("{}")) as FetchLike);
  const res = await adapter.executeEsxiToKvmMigration(esxi, kvm, winVm, { migration: parseEsxiMigrationOptions({ virtio_win_iso: "/srv/iso/virtio-win-0.1.262.iso" }) });
  assert.equal(res.ok, true, res.detail);
  const v2v = remoteArgv(find(calls, "virt-v2v")!);
  assert.deepEqual(v2v.slice(0, 3), ["env", "VIRTIO_WIN=/srv/iso/virtio-win-0.1.262.iso", "virt-v2v"]);
  const attach = remoteArgv(calls.find((c) => remoteArgv(c).includes("attach-disk"))!);
  assert.deepEqual(attach, ["virsh", "-c", "qemu:///system", "attach-disk", "dc-01", "/srv/iso/virtio-win-0.1.262.iso", "sdb", "--type", "cdrom", "--mode", "readonly", "--config"]);
  assert.equal(res.plan.virtio_win_iso, "/srv/iso/virtio-win-0.1.262.iso");
});

test("ESXi->KVM pipeline (hostd target): converts into the image library over ssh, then creates the VM through hostd with the source MAC", async () => {
  const { calls, runner } = recorder();
  const posts: Array<{ url: string; body: Json }> = [];
  const vcenterLookups: string[] = [];
  const fetchFn: FetchLike = async (input, init) => {
    // vCenter cannot resolve the VM's compute path here (404): the planner's default vpx path is kept
    if (/\/api\/(session|vcenter\/)/.test(String(input))) {
      vcenterLookups.push(String(input));
      return new Response(null, { status: 404 });
    }
    posts.push({ url: String(input), body: JSON.parse(String(init?.body ?? "{}")) });
    return new Response(JSON.stringify({ id: "vm-w1", name: "dc-01", vnc_port: 5901 }), { status: 201, headers: { "content-type": "application/json" } });
  };
  const adapter = new EsxiBridgeAdapter(runner, fetchFn);
  const res = await adapter.executeEsxiToKvmMigration(esxi, hostd, winVm);
  assert.equal(res.ok, true, res.detail);
  assert.ok(vcenterLookups.length > 0, "the vpx path is looked up in vCenter when not given");
  assert.match(remoteArgv(find(calls, "virt-v2v")!).join(" "), /vpx:\/\/[^ ]+\/ha-datacenter\//, "lookup failed: default path kept");
  assertSecretHygiene(calls, res as unknown as Json);
  for (const c of calls) assert.equal(dest(c), "10.20.1.61");
  const conv = remoteArgv(find(calls, "qemu-img")!);
  assert.equal(conv.at(-1), "/var/lib/opensphere-hostd/images/dc-01-v2v.qcow2");
  assert.deepEqual(conv.slice(1, 6), ["convert", "-f", "qcow2", "-O", "qcow2"]);
  const iso = remoteArgv(calls.find((c) => remoteArgv(c).join(" ").includes("virtio-win.iso") && remoteArgv(c)[0] === "install")!);
  assert.deepEqual(iso, ["install", "-m", "0644", "/usr/share/virtio-win/virtio-win.iso", "/var/lib/opensphere-hostd/images/virtio-win.iso"]);
  assert.equal(posts.length, 1);
  assert.equal(posts[0]!.url, "http://10.20.1.61:8445/host/v1/vms");
  assert.equal(posts[0]!.body.base_image, "dc-01-v2v.qcow2");
  assert.equal(posts[0]!.body.seed_iso, "virtio-win.iso");
  assert.equal(posts[0]!.body.mac_address, "00:50:56:aa:bb:02");
  assert.deepEqual(remoteArgv(calls.at(-1)!).slice(0, 3), ["rm", "-f", "--"]);
});

test("ESXi->KVM pipeline (proxmox target): qm create imports the qcow2 with the source MAC; Windows gets an ide2 virtio-win CD", async () => {
  const { calls, runner } = recorder();
  const adapter = new EsxiBridgeAdapter(runner, (async () => new Response("{}")) as FetchLike);
  const res = await adapter.executeEsxiToKvmMigration(esxi, pve, winVm, { migration: parseEsxiMigrationOptions({ target_vmid: 4100, target_storage: "local-zfs", target_bridge: "vmbr1" }) });
  assert.equal(res.ok, true, res.detail);
  assertSecretHygiene(calls, res as unknown as Json);
  for (const c of calls) assert.equal(dest(c), "10.20.1.71");
  assert.ok(!find(calls, "qemu-img"), "Proxmox imports the virt-v2v qcow2 directly");
  const v2v = remoteArgv(find(calls, "virt-v2v")!);
  assert.deepEqual(v2v.slice(0, 2), ["env", "VIRTIO_WIN=/var/lib/vz/template/iso/virtio-win.iso"]);
  const qm = remoteArgv(calls.find((c) => remoteArgv(c)[0] === "qm" && remoteArgv(c)[1] === "create")!);
  const opt = (k: string) => qm[qm.indexOf(k) + 1];
  assert.equal(qm[2], "4100");
  assert.equal(opt("--name"), "dc-01");
  assert.equal(opt("--memory"), "4096");
  assert.equal(opt("--cores"), "2");
  assert.equal(opt("--net0"), "virtio=00:50:56:aa:bb:02,bridge=vmbr1");
  assert.equal(opt("--scsi0"), "local-zfs:0,import-from=/var/lib/opensphere/v2v-staging/dc-01-sda");
  assert.equal(opt("--ostype"), "win11");
  assert.equal(opt("--ide2"), "local:iso/virtio-win.iso,media=cdrom");
  assert.equal(res.plan.target_disk_path, "local-zfs:vm-4100-disk-0");
});

test("ESXi->KVM pipeline: unsupported targets and unsafe option values are refused at plan time", () => {
  const adapter = new EsxiBridgeAdapter(recorder().runner);
  assert.throws(() => adapter.planEsxiToKvmMigration(esxi, hyperv, linuxVm), /kvm-ssh, hostd or proxmox/);
  assert.throws(() => parseEsxiMigrationOptions({ virtio_win_iso: "/srv/iso/x.iso; reboot" }), /virtio_win_iso/);
  assert.throws(() => parseEsxiMigrationOptions({ static_ips: [{ mac: "zz", address: "10.0.0.1", prefix: 24 }] }), /mac/);
  assert.throws(() => parseEsxiMigrationOptions({ static_ips: [{ mac: "00:50:56:aa:bb:01", address: "10.0.0.1", prefix: 99 }] }), /prefix/);
  assert.throws(() => parseEsxiMigrationOptions({ target_vmid: 5 }), /target_vmid/);
  // no_verify adds a `?` to the vpx URI: that one remote argument is single-quoted for the remote shell.
  const nv = adapter.planEsxiToKvmMigration(esxi, kvm, linuxVm, parseEsxiMigrationOptions({ vcenter_no_verify: true }));
  const v2vArgs = nv.steps.find((s) => s.name === "virt-v2v-convert")!.args;
  assert.equal(v2vArgs[v2vArgs.indexOf("-ic") + 1], "'vpx://administrator%40vsphere.local@vc01.lab.local/ha-datacenter/vc01.lab.local?no_verify=1'");
  // Dry-run planning shows the same steps without a password anywhere.
  assert.throws(() => adapter.planEsxiToKvmMigration(esxi, pve, linuxVm), /target_vmid is required/);
  const plan = adapter.planEsxiToKvmMigration(esxi, pve, linuxVm, parseEsxiMigrationOptions({ target_vmid: 4200 }));
  assert.ok(plan.steps.some((s) => s.name === "remove-passfile" && s.always === true));
  assert.ok(!JSON.stringify(plan).includes(PASSWORD));
});
