#!/usr/bin/env bash
# OpenSphere multi-host lab: 3 hypervisor hosts + NFS datastore + Redfish BMC, then the e2e suite.
#
#   oslab-underlay 172.31.250.0/24  management + VTEP + migration network   (hosts .11 .12 .13, nfs .5, ctl .2)
#   oslab-oob      172.31.251.0/24  out-of-band BMC network                 (bmc .3, hosts .11 .12 .13)
#
# Every host is a privileged container with its own network namespace: real kernel bridges,
# VXLAN/Geneve devices, nftables, /dev/kvm QEMU, and an NFSv4.2 mount of the shared datastore.
# Usage: appliance/lab/run-e2e.sh [--keep]      (needs Docker + /dev/kvm; image opensphere-lab:local)
set -euo pipefail
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
LAB="$REPO/.lab"
KEEP=0; [ "${1:-}" = "--keep" ] && KEEP=1
TOKEN="${OSLAB_TOKEN:-$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')}"
BMC_PASS="${OSLAB_BMC_PASS:-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')}"
IMG=opensphere-lab:local
HOSTS=(h1 h2 h3)
LIMITS=(--cpus 3 --memory 3g)
mkdir -p "$LAB/guest"

rm_container() { # retry: a fenced host's NFS mount can delay removal
  for _ in $(seq 1 30); do
    docker rm -f "$1" >/dev/null 2>&1 || true
    docker ps -a --format '{{.Names}}' | grep -qx "$1" || return 0
    sleep 1
  done
  echo "[lab] WARNING: could not remove $1" >&2
}

teardown() {
  for h in "${HOSTS[@]}"; do rm_container "oslab-$h"; done
  rm_container oslab-bmc; rm_container oslab-ctl
  for c in oslab-ceph-osd1 oslab-ceph-osd2 oslab-ceph-osd3 oslab-ceph-mon; do rm_container "$c"; done
  if docker ps -a --format '{{.Names}}' | grep -qx oslab-nfs; then
    docker stop -t 15 oslab-nfs >/dev/null 2>&1 || true   # TERM trap stops kernel nfsd threads cleanly
    docker rm -f oslab-nfs >/dev/null 2>&1 || true
  fi
  docker network rm oslab-underlay oslab-oob >/dev/null 2>&1 || true
}
teardown
docker volume rm oslab-nfsdata oslab-cephconf oslab-ceph-mon oslab-ceph-osd1 oslab-ceph-osd2 oslab-ceph-osd3 >/dev/null 2>&1 || true
# Squid (v19). Hypervisor hosts run the matching Squid client (see Dockerfile.lab).
CEPH_IMG="${OSLAB_CEPH_IMAGE:-quay.io/ceph/ceph:v19}"

echo "[lab] guest image + runtime"
[ -s "$LAB/guest/guest-initrd" ] || docker run --rm -v "$REPO:/src:ro" -v "$LAB/guest:/out" "$IMG" bash /src/appliance/lab/build-test-guest.sh /out >/dev/null
docker volume create oslab-rt >/dev/null
docker run --rm -v "$REPO:/src:ro" -v oslab-rt:/rt "$IMG" bash -euc '
  mkdir -p /rt/repo && cp -a /src/. /rt/repo/ && rm -rf /rt/repo/.lab /rt/repo/dist-iso
  cd /rt/repo && { [ -x node_modules/.bin/tsx ] || npm install --no-audit --no-fund --loglevel=error >/dev/null; }'

echo "[lab] networks"
docker network create --subnet 172.31.250.0/24 --gateway 172.31.250.1 oslab-underlay >/dev/null
docker network create --subnet 172.31.251.0/24 --gateway 172.31.251.1 oslab-oob >/dev/null

echo "[lab] NFSv4.2 datastore server"
docker volume create oslab-nfsdata >/dev/null
docker run -d --name oslab-nfs --privileged --network oslab-underlay --ip 172.31.250.5 -v oslab-nfsdata:/export "$IMG" bash -c '
  mkdir -p /var/lib/nfs/v4recovery; mount -t nfsd nfsd /proc/fs/nfsd
  echo "/export 172.31.250.0/24(rw,sync,no_root_squash,no_subtree_check,fsid=0)" > /etc/exports
  rpcbind -w; exportfs -ra; rpc.nfsd -N 3 -V 4 --grace-time 10 --lease-time 10 16
  trap "exportfs -ua; rpc.nfsd 0; exit 0" TERM
  rpc.mountd -N 2 -N 3 -V 4 -F & wait' >/dev/null

echo "[lab] Ceph cluster: mon/mgr + 3 BlueStore OSDs, pool 'opensphere' size=3"
for v in oslab-cephconf oslab-ceph-mon oslab-ceph-osd1 oslab-ceph-osd2 oslab-ceph-osd3; do docker volume create "$v" >/dev/null; done
docker run -d --name oslab-ceph-mon --hostname ceph-mon --network oslab-underlay --ip 172.31.250.6 --memory 2g \
  -v oslab-cephconf:/etc/ceph -v oslab-ceph-mon:/var/lib/ceph -v "$REPO/appliance/lab/ceph-node.sh:/ceph-node.sh:ro" \
  --entrypoint bash "$CEPH_IMG" /ceph-node.sh mon 172.31.250.6 172.31.250.0/24 >/dev/null
for n in 1 2 3; do
  docker run -d --name "oslab-ceph-osd$n" --hostname "ceph-osd$n" --network oslab-underlay --ip "172.31.250.$((6 + n))" --memory 2g \
    -v oslab-cephconf:/etc/ceph -v "oslab-ceph-osd$n:/var/lib/ceph/osd" -v "$REPO/appliance/lab/ceph-node.sh:/ceph-node.sh:ro" \
    --entrypoint bash "$CEPH_IMG" /ceph-node.sh osd >/dev/null
done
for _ in $(seq 1 120); do
  docker exec oslab-ceph-mon ceph osd stat -f json 2>/dev/null | grep -q '"num_up_osds":3' && break; sleep 2
done
docker exec oslab-ceph-mon bash -c 'ceph osd pool create opensphere 32 32 >/dev/null && ceph osd pool set opensphere size 3 >/dev/null && ceph osd pool set opensphere min_size 2 >/dev/null && rbd pool init opensphere && ceph -s | sed -n "1,14p"'

echo "[lab] Redfish BMC (out-of-band)"
SYSTEMS="h1=oslab-h1,h2=oslab-h2,h3=oslab-h3"
docker run -d --name oslab-bmc --network oslab-oob --ip 172.31.251.3 \
  -v /var/run/docker.sock:/var/run/docker.sock -v oslab-rt:/opt/rt:ro \
  -e BMC_USER=root -e BMC_PASSWORD="$BMC_PASS" -e BMC_SYSTEMS="$SYSTEMS" \
  "$IMG" /opt/rt/repo/node_modules/.bin/tsx /opt/rt/repo/appliance/lab/redfish-bmc.ts >/dev/null

echo "[lab] hypervisor hosts"
i=11
for h in "${HOSTS[@]}"; do
  ip="172.31.250.$i"
  docker create --name "oslab-$h" --hostname "$h" --privileged "${LIMITS[@]}" \
    --network oslab-underlay --ip "$ip" \
    -v oslab-rt:/opt/rt:ro -v "$LAB/guest:/opt/guest:ro" -v oslab-cephconf:/etc/ceph:ro \
    -e OPENSPHERE_HOSTD_ID="$h" -e OPENSPHERE_HOSTD_TOKEN="$TOKEN" \
    -e OPENSPHERE_HOSTD_HOST=0.0.0.0 -e OPENSPHERE_HOSTD_VNC_BIND=0.0.0.0 \
    -e OPENSPHERE_HOSTD_ADVERTISE="$ip" -e OPENSPHERE_HOSTD_MIGRATION_ADDR="$ip" -e OPENSPHERE_HOSTD_VTEP_IP="$ip" \
    -e OPENSPHERE_HOSTD_DATASTORES="nfs01=/datastore/nfs01,ceph01=rbd:opensphere" -e OPENSPHERE_HOSTD_STATE_DIR=/var/lib/opensphere-hostd \
    "$IMG" bash -c '
      mkdir -p /datastore/nfs01
      for t in $(seq 1 30); do mount -t nfs4 -o vers=4.2,hard,timeo=30 172.31.250.5:/ /datastore/nfs01 && break; sleep 1; done
      exec /opt/rt/repo/node_modules/.bin/tsx /opt/rt/repo/apps/hostd/src/index.ts' >/dev/null
  docker network connect --ip "172.31.251.$i" oslab-oob "oslab-$h"
  docker start "oslab-$h" >/dev/null
  i=$((i + 1))
done

echo "[lab] e2e suite"
set +e
docker run --rm --name oslab-ctl --network oslab-underlay --ip 172.31.250.2 \
  -v /var/run/docker.sock:/var/run/docker.sock -v oslab-rt:/opt/rt:ro -v "$LAB:/lab" \
  -e OSLAB_TOKEN="$TOKEN" -e OSLAB_BMC_PASS="$BMC_PASS" -e OSLAB_ONLY="${OSLAB_ONLY:-}" \
  "$IMG" bash -c "cd /opt/rt/repo && exec node_modules/.bin/tsx appliance/lab/e2e.ts"
RC=$?
set -e
for h in "${HOSTS[@]}"; do docker logs "oslab-$h" > "$LAB/hostd-$h.log" 2>&1 || true; done
docker logs oslab-bmc > "$LAB/bmc.log" 2>&1 || true
[ "$KEEP" = 1 ] || teardown
exit $RC
