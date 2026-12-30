#!/usr/bin/env bash
# LAB ONLY — minimal Ceph (Squid) cluster for OpenSphere's multi-host lab, no cephadm.
#   ceph-node.sh mon <ip> <public_network>   mon.a + mgr.a, writes /etc/ceph (shared volume)
#   ceph-node.sh osd                          one BlueStore OSD on a file-backed block device
# /etc/ceph is a shared volume (ceph.conf + client.admin keyring), read-only for hypervisor hosts.
set -euo pipefail
ROLE="$1"

if [ "$ROLE" = "mon" ]; then
  IP="$2"; NET="$3"
  if [ ! -f /var/lib/ceph/mon/ceph-a/done ]; then
    FSID="$(uuidgen)"
    cat > /etc/ceph/ceph.conf <<EOF
[global]
fsid = $FSID
mon_initial_members = a
mon_host = $IP
public_network = $NET
auth_cluster_required = cephx
auth_service_required = cephx
auth_client_required = cephx
osd_pool_default_size = 3
osd_pool_default_min_size = 2
osd_pool_default_pg_autoscale_mode = off
mon_warn_on_pool_no_redundancy = false
mon_osd_down_out_interval = 30
osd_heartbeat_grace = 8
osd_heartbeat_interval = 2
bluestore_block_create = true
bluestore_block_size = 6442450944
osd_memory_target = 939524096
EOF
    ceph-authtool --create-keyring /tmp/mon.keyring --gen-key -n mon. --cap mon 'allow *' >/dev/null
    ceph-authtool --create-keyring /etc/ceph/ceph.client.admin.keyring --gen-key -n client.admin \
      --cap mon 'allow *' --cap osd 'allow *' --cap mds 'allow *' --cap mgr 'allow *' >/dev/null
    ceph-authtool /tmp/mon.keyring --import-keyring /etc/ceph/ceph.client.admin.keyring >/dev/null
    chmod 0644 /etc/ceph/ceph.client.admin.keyring   # lab: hosts mount it read-only
    monmaptool --create --addv a "[v2:$IP:3300,v1:$IP:6789]" --fsid "$FSID" /tmp/monmap >/dev/null
    mkdir -p /var/lib/ceph/mon/ceph-a
    ceph-mon --mkfs -i a --monmap /tmp/monmap --keyring /tmp/mon.keyring
    touch /var/lib/ceph/mon/ceph-a/done
  fi
  ceph-mon -i a --public-addr "$IP"
  for _ in $(seq 1 30); do ceph -s >/dev/null 2>&1 && break; sleep 1; done
  mkdir -p /var/lib/ceph/mgr/ceph-a
  [ -s /var/lib/ceph/mgr/ceph-a/keyring ] || ceph auth get-or-create mgr.a mon 'allow profile mgr' osd 'allow *' mds 'allow *' -o /var/lib/ceph/mgr/ceph-a/keyring
  ceph-mgr -i a
  ceph config set mon auth_allow_insecure_global_id_reclaim false >/dev/null 2>&1 || true
  echo "[ceph] mon.a + mgr.a up at $IP"
  exec sleep infinity
fi

if [ "$ROLE" = "osd" ]; then
  for _ in $(seq 1 60); do [ -s /etc/ceph/ceph.client.admin.keyring ] && ceph -s >/dev/null 2>&1 && break; sleep 1; done
  if [ ! -f /var/lib/ceph/osd/id ]; then
    UUID="$(uuidgen)"
    ID="$(ceph osd new "$UUID")"
    mkdir -p "/var/lib/ceph/osd/ceph-$ID"
    ceph auth get-or-create "osd.$ID" mon 'allow profile osd' mgr 'allow profile osd' osd 'allow *' -o "/var/lib/ceph/osd/ceph-$ID/keyring" >/dev/null
    ceph-osd -i "$ID" --mkfs --osd-uuid "$UUID" --osd-objectstore bluestore >/dev/null 2>&1
    echo "$ID" > /var/lib/ceph/osd/id
  fi
  ID="$(cat /var/lib/ceph/osd/id)"
  echo "[ceph] osd.$ID starting on $(hostname)"
  exec ceph-osd -i "$ID" -f
fi
echo "usage: ceph-node.sh mon <ip> <net> | osd" >&2; exit 2
