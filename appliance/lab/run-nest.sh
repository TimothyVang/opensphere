#!/usr/bin/env bash
# Two nested OpenSphere hosts on a VMware ESXi/vCenter server, end to end.
#
#   NEST_SUITE=full  (default) hosts install themselves to disk from the seed, boot it, get registered in an
#                    OpenSphere control plane started here, and nest-full-e2e.ts drives everything through MCP
#   NEST_SUITE=basic hosts run live from the ISO; nest-e2e.ts (overlays, vMotion, replication, HA + fencing)
#
# Usage: run-nest.sh <work-dir> <opensphere-amd64.iso> <x86_64-guest-dir> <lan-ip> <lan-cidr24-prefix>
#   e.g. run-nest.sh ~/nest dist-iso-amd64/opensphere-host-3.0-amd64.iso .lab/nest/guest 198.51.100.100 198.51.100
# Needs: docker, govc on PATH with GOVC_URL/GOVC_USERNAME/GOVC_PASSWORD (vCenter or ESXi), the lab image
# (opensphere-lab:local; the full suite installs the control plane deps into the oslab-cp-modules volume), and a port group (NEST_NET,
# default "VM Network") with DHCP on <lan-cidr24-prefix>.0/24.
# Tear down: nest-esxi.sh down; docker rm -f oslab-nest-nfs oslab-nest-bmc oslab-nest-e2e oslab-nest-cp
set -euo pipefail
WORK="$1"; ISO="$2"; GUEST="$(cd "$3" && pwd)"; LAN_IP="$4"; PREFIX="$5"
SUITE="${NEST_SUITE:-full}"
NFS_PORT="${NEST_NFS_PORT:-2049}"   # set when the lab machine already runs an NFS server on 2049
HERE="$(cd "$(dirname "$0")" && pwd)"; REPO="$(cd "$HERE/../.." && pwd)"; IMG="${OSLAB_IMAGE:-opensphere-lab:local}"
mkdir -p "$WORK"; WORK="$(cd "$WORK" && pwd)"; umask 077

# per-run secrets (never printed): hostd token, BMC password, control-plane admin password, root SSH key
for f in hostd-token bmc-pass cp-pass; do [ -s "$WORK/$f" ] || head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$WORK/$f"; done
[ -f "$WORK/nest_key" ] || ssh-keygen -q -t ed25519 -N "" -C oslab-nest -f "$WORK/nest_key"

GOVC_BIN="$(command -v govc)"
if [ "${NEST_RESUME:-0}" = 1 ]; then
  # reuse the installed hosts, NFS and BMC of a previous run: only the control plane and the e2e start again
  echo "[nest] resume: reusing the hosts, NFS datastore and BMC"
  docker rm -f oslab-nest-e2e oslab-nest-cp >/dev/null 2>&1 || true
else
echo "[nest] seeds (label OSPHERESEED: hostd.env, authorized_keys, fstab$([ "$SUITE" = full ] && echo ', install'))"
for h in a b; do
  rm -rf "$WORK/seed-$h"; mkdir -p "$WORK/seed-$h"
  printf 'OPENSPHERE_HOSTD_TOKEN=%s\nOPENSPHERE_HOSTD_PORT=8445\nOPENSPHERE_HOSTD_HOST=0.0.0.0\nOPENSPHERE_HOSTD_VNC_BIND=0.0.0.0\nOPENSPHERE_HOSTD_ID=nest-%s\nOPENSPHERE_HOSTD_DATASTORES=nfs01=/datastore/nfs01\n' "$(cat "$WORK/hostd-token")" "$h" > "$WORK/seed-$h/hostd.env"
  cp "$WORK/nest_key.pub" "$WORK/seed-$h/authorized_keys"
  echo "$LAN_IP:/ /datastore/nfs01 nfs4 vers=4.2,port=$NFS_PORT,hard,timeo=30,_netdev 0 0" > "$WORK/seed-$h/fstab"
  [ "$SUITE" = full ] && echo "disk=/dev/sda" > "$WORK/seed-$h/install"
done
docker run --rm -v "$WORK:/w" "$IMG" bash -c "command -v xorriso >/dev/null || { apt-get update -qq; apt-get install -y -qq xorriso; } >/dev/null 2>&1
  for h in a b; do xorriso -as mkisofs -quiet -V OSPHERESEED -r -J -o /w/seed-\$h.iso /w/seed-\$h; done; chown $(id -u):$(id -g) /w/seed-*.iso"

echo "[nest] NFSv4.2 datastore on $LAN_IP:$NFS_PORT (fresh), Redfish BMC on $LAN_IP:18000"
docker stop -t 15 oslab-nest-nfs >/dev/null 2>&1 || true   # TERM trap stops the kernel nfsd threads cleanly
docker rm -f oslab-nest-nfs oslab-nest-bmc oslab-nest-e2e oslab-nest-cp >/dev/null 2>&1 || true
for _ in $(seq 1 30); do docker ps -a --format '{{.Names}}' | grep -qE '^oslab-nest-(nfs|bmc|e2e|cp)$' || break; sleep 1; done
docker network create oslab-nest >/dev/null 2>&1 || true
docker volume rm oslab-nest-nfs >/dev/null 2>&1 || true
docker run -d --name oslab-nest-nfs --privileged --network oslab-nest -p "$LAN_IP:$NFS_PORT:2049" -v oslab-nest-nfs:/export "$IMG" bash -c '
  mkdir -p /var/lib/nfs/v4recovery; mount -t nfsd nfsd /proc/fs/nfsd
  echo "/export *(rw,sync,no_root_squash,no_subtree_check,insecure,fsid=0)" > /etc/exports
  rpcbind -w; exportfs -ra; rpc.nfsd -N 3 -V 4 --grace-time 10 --lease-time 10 16
  trap "exportfs -ua; rpc.nfsd 0; exit 0" TERM
  rpc.mountd -N 2 -N 3 -V 4 -F & wait' >/dev/null   # mountd answers the kernel export-cache upcalls (v4 too)
docker run -d --name oslab-nest-bmc --net host -v "$HERE:/lab:ro" -v "$GOVC_BIN:/usr/local/bin/govc:ro" \
  -e BMC_BACKEND=govc -e GOVC_BIN=/usr/local/bin/govc -e GOVC_URL -e GOVC_USERNAME -e GOVC_PASSWORD -e GOVC_INSECURE=1 \
  -e BMC_HOST="$LAN_IP" -e BMC_PORT=18000 -e BMC_USER=fence -e BMC_PASSWORD="$(cat "$WORK/bmc-pass")" \
  -e BMC_SYSTEMS="nest-a=osphere-nest-a,nest-b=osphere-nest-b" "$IMG" node /lab/redfish-bmc.ts >/dev/null

echo "[nest] nested hosts"
bash "$HERE/nest-esxi.sh" down
if [ "$SUITE" = full ]; then
  bash "$HERE/nest-esxi.sh" up "$ISO" "$WORK/seed-a.iso" "$WORK/seed-b.iso" 2>&1 | grep -v Uploading
  echo "[nest] waiting for the seeded unattended installs (each host powers off when done)"
  bash "$HERE/nest-esxi.sh" boot-disk
else
  NEST_EXTRA_GB=0 bash "$HERE/nest-esxi.sh" up "$ISO" "$WORK/seed-a.iso" "$WORK/seed-b.iso" 2>&1 | grep -v Uploading
fi
fi
declare -A IPS
for _ in $(seq 1 90); do
  for i in $(seq 1 254); do
    ( id="$(curl -s --max-time 2 "http://$PREFIX.$i:8445/host/v1/health" | grep -o '"host_id":"nest-[ab]"' | cut -d'"' -f4)"; [ -n "$id" ] && echo "$id $PREFIX.$i" ) &
  done > "$WORK/scan.txt"; wait
  while read -r id ip; do IPS[$id]="$ip"; done < "$WORK/scan.txt"
  [ -n "${IPS[nest-a]:-}" ] && [ -n "${IPS[nest-b]:-}" ] && break
  sleep 10
done
echo "[nest] nest-a=${IPS[nest-a]:-?} nest-b=${IPS[nest-b]:-?}"
if [ "${NEST_RESUME:-0}" = 1 ]; then
  # leftover test VMs from the interrupted run
  for ip in "${IPS[nest-a]}" "${IPS[nest-b]}"; do
    for v in $(curl -s -H "Authorization: Bearer $(cat "$WORK/hostd-token")" "http://$ip:8445/host/v1/vms" | grep -o '"id":"[^"]*"' | cut -d'"' -f4); do
      curl -s -o /dev/null -X DELETE -H "Authorization: Bearer $(cat "$WORK/hostd-token")" "http://$ip:8445/host/v1/vms/$v"
    done
  done
fi
mkdir -p "$WORK/out"
COMMON=(-v "$HERE:/lab:ro" -v "$WORK:/nest:ro" -v "$GUEST:/guest:ro" -v "$WORK/out:/out" -v "$GOVC_BIN:/usr/local/bin/govc:ro"
  -e GOVC_URL -e GOVC_USERNAME -e GOVC_PASSWORD -e GOVC_INSECURE=1
  -e NEST_A="${IPS[nest-a]}" -e NEST_B="${IPS[nest-b]}" -e NEST_TOKEN_FILE=/nest/hostd-token -e NEST_KEY=/nest/nest_key
  -e NEST_GUEST_DIR=/guest -e NEST_BMC_URL="http://$LAN_IP:18000" -e NEST_BMC_PASS_FILE=/nest/bmc-pass -e NEST_NFS_IP="$LAN_IP" -e NEST_OUT=/out)

if [ "$SUITE" = basic ]; then
  docker run --name oslab-nest-e2e --net host "${COMMON[@]}" "$IMG" bash -c "apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq openssh-client >/dev/null 2>&1; node /lab/nest-e2e.ts"
  exit $?
fi

echo "[nest] OpenSphere control plane on 0.0.0.0:18443 (live drivers on, admin password in $WORK/cp-pass)"
docker run -d --name oslab-nest-cp --net host -v "$REPO:/src:ro" -v oslab-cp-modules:/x/node_modules -v "$WORK:/nest:ro" \
  -e OPENSPHERE_HOST=0.0.0.0 -e OPENSPHERE_PORT=18443 -e OPENSPHERE_DB=/data/cp.sqlite -e OPENSPHERE_ENABLE_LIVE_DRIVERS=1 \
  "$IMG" bash -c 'set -e; mkdir -p /x /data; cd /src && tar cf - --exclude=./.lab --exclude=./dist-iso --exclude=./dist-iso-amd64 --exclude=./node_modules . | tar xf - -C /x
    cd /x; npm install --no-audit --no-fund --loglevel=error >/tmp/npm.log 2>&1 || { tail -20 /tmp/npm.log; exit 1; }  # current package.json (cached in a volume)
    npm run -s build:web >/tmp/web.log 2>&1 || echo "web build failed (API still runs)"
    export OPENSPHERE_HOSTD_TOKEN="$(cat /nest/hostd-token)" OPENSPHERE_ADMIN_PASSWORD="$(cat /nest/cp-pass)"
    exec node_modules/.bin/tsx apps/server/src/index.ts' >/dev/null
for _ in $(seq 1 300); do curl -sf -o /dev/null --max-time 2 "http://127.0.0.1:18443/healthz" && break; sleep 2; done   # first run: npm install + web build

docker run --name oslab-nest-e2e --net host "${COMMON[@]}" -e NEST_CP_URL=http://127.0.0.1:18443 -e NEST_CP_PASS_FILE=/nest/cp-pass -e NEST_LAN_CIDR="$PREFIX.0/24" \
  "$IMG" bash -c "apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq openssh-client >/dev/null 2>&1; node /lab/nest-full-e2e.ts"
