# OpenSphere bare-metal host: overlays, live migration, HA, replication and the installer ISO

`opensphere-hostd` (`apps/hostd/src/`) is the per-host agent that replaces ESXi `hostd` + `vpxa` + FDM.
This page covers what it does on a real Linux/KVM host, how it was validated, and what is still missing.

| Module | What it does |
| --- | --- |
| `overlay.ts` | Kernel overlays: per-segment Linux bridge `osb<vni>`; **VXLAN** device with one all-zero FDB entry per peer VTEP (head-end replication) plus MAC learning; **Geneve** as one point-to-point device per peer with bridge-port `isolated on` (split horizon, so a full mesh does not loop); VM NICs as taps; MTU = underlay − 50. DFW apply via `nft -c` then `nft -f -`, either as compiled (`inet`, routed traffic) or re-targeted to the `bridge` family, scoped to overlay bridges, with ARP/ND allowed so `policy drop` does not break L2 resolution. Only `opensphere_dfw` tables are accepted. **`datapath: "ovs"`** builds the segment on Open vSwitch instead: an OVS bridge with one VXLAN/Geneve tunnel port per peer (`key` = VNI), tunnel ports `protected` (OVS split horizon), VM taps as OVS ports. |
| `zfs.ts` | **ZFS datastores** (`name=zfs:<pool>/<dataset>`): VM disks are sparse zvols opened raw. **zfs send/recv replication**: every `interval_sec` the source snapshots the zvol and streams `zfs send` (full, then incremental) to the target hostd, which runs `zfs recv -F` and registers an HA replica (RPO = interval; the last two snapshots are kept). Pools are created only on whole, unused disks and re-imported at boot. |
| `ceph.ts` | **Ceph deployment** with the packaged daemons: bootstrap (fsid, keyrings, monmap, `ceph-mon --mkfs`, `ceph-mon@`/`ceph-mgr@` units), join (conf + admin keyring, passed host to host by the control plane, never returned to callers), BlueStore OSDs via `ceph-volume lvm create` on unused whole disks, replicated RBD pools registered as datastores. |
| `qmp.ts` | QMP client (id-matched replies, buffered events). |
| `index.ts` → `migrateVm` | **Live migration**: the target starts QEMU from the same `buildQemuArgs()` with `-incoming defer`; the source runs RAM pre-copy (`downtime-limit`, `max-bandwidth`). Shared datastore: memory only. Non-shared: `blockdev-mirror` to the target's NBD export first, `pause-before-switchover`, drain and detach the mirror while the guest CPUs are paused, then `migrate-continue`. Any failure rolls back: the source keeps running and the target is torn down. |
| `index.ts` → datastores | `OPENSPHERE_HOSTD_DATASTORES=nfs01=/mnt/nfs01,ceph01=rbd:<pool>`: POSIX mounts (local/NFS/CephFS) hold qcow2 files; **Ceph RBD** datastores hold raw RBD images opened with QEMU's native `rbd` driver (`/etc/ceph` config + keyring). Both count as shared storage for live migration and HA; disk visibility is checked with `rbd info` for RBD. |
| `index.ts` → replication | **Synchronous replica** on a peer: the peer serves an empty qcow2 with `qemu-nbd --cache=writethrough`; the source runs `blockdev-mirror` with `copy-mode: write-blocking`, so a guest write completes only after both copies have it. |
| `ha.ts` | **HA agent**: network heartbeats to peers plus datastore heartbeats (sequence files on the shared datastore) to tell *isolated* from *failed*; deterministic leader (lowest live host id); **fence first** (Redfish/IPMI, confirmed `PowerState=Off`), then restart from the shared datastore (leader) or from the local replica (replica holder); compare-and-swap ownership registry with epochs; isolation response (power off protected VMs when every peer and the isolation address are unreachable). `require_fence` (default on) refuses to restart without a confirmed fence. **Restart priority** (`ha_priority` high/medium/low/disabled) orders restarts; **admission control** (`admission_control.host_failures_to_tolerate`) refuses protected power-ons the surviving hosts could not absorb (409 with the arithmetic); **re-protection**: a VM restarted from its replica gets a new synchronous replica on a live peer automatically. Datastore I/O is asynchronous with timeouts, so a stalled hard NFS mount cannot freeze the agent or the API. |
| `fence.ts` | Redfish `ComputerSystem.Reset` (`ForceOff`/`On`) with system discovery (iDRAC `System.Embedded.1`, iLO, XCC, OpenBMC) and `ipmitool lanplus`. |
| `kvmCpuAffinity()` | On heterogeneous arm64 SoCs (e.g. NVIDIA GB10: Cortex-X925 + Cortex-A725) KVM `-cpu host` guests fault when a vCPU migrates between core types. hostd pins QEMU to the highest-capacity homogeneous cluster (`OPENSPHERE_HOSTD_CPUSET` overrides). Found during validation: the same ISO alternately booted and faulted in UEFI until pinned. |

## API (all under `/host/v1`, Bearer token)

| Method & path | Purpose |
| --- | --- |
| `GET/POST /network/segments`, `GET/PUT/DELETE /network/segments/:id` | Overlay segments `{id, vni, type: vxlan|geneve, peers[], local_ip?, underlay_dev?, mtu?, host_cidr?}`; GET shows live bridge ports, tunnel parameters and the VTEP FDB |
| `POST/GET/DELETE /network/dfw[?family=bridge]` | Apply / list / remove the compiled DFW (`{ruleset, family}`) |
| `POST /vms` | Create a VM: `datastore`, `networks: [{segment_id, mac}]`, `kernel/initrd/append`, `firmware: uefi|bios`, `ha_protected` |
| `POST /vms/:id/migrate` | Live migrate `{target_url, target_token, storage?: shared|copy, max_downtime_ms?, max_bandwidth_mbps?}`; returns QEMU and hostd timings |
| `POST /migrations/incoming`, `POST /migrations/:id/complete|abort` | Target side of a migration (called by the source hostd) |
| `POST/GET/DELETE /vms/:id/replication` | Start / inspect / stop synchronous replication `{target_url, target_token}` |
| `GET/POST/DELETE /replicas` | Replica targets held on this host |
| `GET/PUT/DELETE /ha` | HA status (peers, leader, registry, events) / configure / disable |
| `POST/GET/DELETE /vms/:id/zfs-replication` | zfs send/recv replication `{target_url, target_token, interval_sec}` (zvol disks) |
| `POST /zfs/receive?vm=&snap=`, `DELETE /zfs/replicas/:vm` | Target side of ZFS replication (streamed `zfs recv`) |
| `GET /storage`, `POST /storage/datastores`, `POST /storage/zfs/pools` | Datastores and ZFS pools; add a datastore at runtime; create a pool on unused whole disks |
| `POST /storage/ceph/{bootstrap,join,osd,pool}`, `GET /storage/ceph/{status,join-info}` | Ceph deployment steps and status |
| `GET /vms/:id/serial` | Tail of the guest serial console |

### Control-plane API (cluster-wide, `apps/server/src/virtualization/host-services.ts`)

The control plane drives every `hostd`-driver host in a cluster; the web console's **Host Services** tab uses these endpoints. Without `OPENSPHERE_ENABLE_LIVE_DRIVERS=1` each call returns its per-host plan (dry run) and contacts no host.

| Method & path | Role | Purpose |
| --- | --- | --- |
| `GET /api/v1/clusters/:id/host-services`, `GET /api/v1/hosts/:id/host-services`, `GET /api/v1/host-services/hosts` | ReadOnly | Live hostd health, VTEP, segments and HA state per host |
| `POST /api/v1/clusters/:id/overlays` `{id, vni, type, vtep_ips?, mtu?, learning?}` · `DELETE …/overlays/:seg` | Administrator | Deploy/remove a segment on every host; each host gets its own VTEP (the host part of its address, or `vtep_ips[hostId]`) and all hosts as peers |
| `POST /api/v1/clusters/:id/dfw/apply` `{family: bridge|inet}` · `DELETE …?family=` | Administrator | Push the compiled `opensphere_dfw` ruleset to every host |
| `PUT /api/v1/clusters/:id/ha/agents` `{datastore_dir, isolation_address, interval_ms, failure_timeout_ms, require_fence, fence: {hostId: {type, url, username, password, system_id}}}` · `GET` · `DELETE` | Administrator / ReadOnly | Configure every HA agent with its peers and their fence devices; aggregated status and events |
| `POST /api/v1/vms/:id/replication` `{target_host_id}` · `GET` · `DELETE` | Operator / ReadOnly | Synchronous replication of a VM's disk to another host |

Fence passwords and the hostd token are passed through to the hosts and are never stored by the control plane or written to the audit log. Responses from hosts are scrubbed of secret-named fields before they are returned. Validated in the lab (test `70-control-plane-drives-hostd`) and in `tests/host-services.test.ts`.

HA configuration (`PUT /host/v1/ha`):

```json
{
  "cluster_id": "prod-a", "host_id": "esx01",
  "datastore_dir": "/datastore/nfs01",
  "interval_ms": 1000, "failure_timeout_ms": 6000,
  "isolation_address": "10.0.0.5", "isolation_response": "poweroff",
  "peers": [{ "host_id": "esx02", "url": "https://10.0.0.12:8445", "token": "...",
              "fence": { "type": "redfish", "url": "https://idrac-esx02", "username": "root", "password": "...", "system_id": "System.Embedded.1", "insecure": true } }]
}
```

Pick an `isolation_address` that is reachable only over the management/storage network (the NFS server, for example). In the lab, the Docker gateway was reachable over the out-of-band network too, which hid a real isolation until it was moved.

## Installer ISO

```bash
appliance/opensphere-host/build-iso-in-docker.sh arm64 dist-iso   # or amd64; needs only Docker
OPENSPHERE_SIGNING_KEY=key.pem appliance/opensphere-host/build-iso-in-docker.sh amd64 dist-iso
appliance/opensphere-host/test-boot-iso.sh dist-iso/opensphere-host-3.0-arm64.iso /tmp/boot-test
```

The ISO boots a live system: hostd starts on `:8445`, the DCUI runs on tty1, and the per-host token is in `/etc/opensphere/hostd.env`. GRUB also offers *Install to disk*, which runs `opensphere-install --interactive` (pick a disk, type its name to confirm). `opensphere.autoinstall=/dev/sdX` on the kernel command line installs unattended and powers off; that is the path for iDRAC virtual media or PXE. The installed disk uses GPT (BIOS boot + ESP + ext4 root) and GRUB for both BIOS and UEFI on removable paths, so no NVRAM entries are needed. The ISO's `SHA256SUMS` can be signed (`openssl pkeyutl`, Ed25519 recommended) and verified with `openssl pkeyutl -verify -pubin -inkey pub.pem -rawin -in <sums> -sigfile <sig>`.

**Secure Boot (amd64):** Microsoft-signed shim, then Canonical-signed GRUB, then the Canonical-signed kernel, both on the ISO and on installed disks. It boots with Secure Boot left on and the vendor's default keys. hostd reports `secure_boot` from the EFI variables.

**Provisioning seed:** attach a filesystem labelled `OSPHERESEED` (FAT, ISO9660 or anything `blkid` can read: iDRAC virtual media, a second virtual CD, a USB stick). On first boot it can contain:

| File | Effect |
| --- | --- |
| `hostd.env` | Becomes `/etc/opensphere/hostd.env` (mode 0600): token, `OPENSPHERE_HOSTD_ID`, `OPENSPHERE_HOSTD_DATASTORES`, … |
| `authorized_keys` | Becomes root's keys. SSH is key-only. |
| `fstab` | Appended to `/etc/fstab`. `_netdev` entries (NFS/CephFS datastores) are mounted by `opensphere-datastores.service` before hostd starts. Each attempt is bounded and retried for about 2 minutes. |

Without a seed, a random token is generated. On DHCP-addressed hosts, hostd advertises the address of the default-route interface for migration, HA peers and the VTEP, unless `OPENSPHERE_HOSTD_ADVERTISE`, `OPENSPHERE_HOSTD_MIGRATION_ADDR` or `OPENSPHERE_HOSTD_VTEP_IP` is set. Every boot or install gets its own machine-id, and therefore its own DHCP client ID.

**BMC boot:** `appliance/opensphere-host/bmc-vmedia.ts <bmc> <creds> insert <iso-url> [seed-url] | boot-once | power On | eject` drives Redfish virtual media and a one-time boot override. On iDRAC9 6.x it uses the indexed `Systems/…/VirtualMedia/{1,2}` slots, so the ISO and the seed are mounted together.
