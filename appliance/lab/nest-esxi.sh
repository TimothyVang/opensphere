#!/usr/bin/env bash
# Nested OpenSphere hosts on a VMware ESXi/vSphere server (for multi-host tests on one physical box).
#
#   nest-esxi.sh up   <iso> <seed-a.iso> <seed-b.iso>   upload media, create + power on osphere-nest-{a,b}
#   nest-esxi.sh boot-disk                              after a seeded install powered them off: boot the disk
#   nest-esxi.sh macs                                   print "a=<mac> b=<mac>" (find the DHCP leases by MAC)
#   nest-esxi.sh down                                   power off + destroy both VMs and the uploaded media
#
# Each VM: EFI firmware with Secure Boot, hardware-assisted virtualization exposed (nested KVM), vmxnet3 on
# NEST_NET, CD 1 = OpenSphere ISO, CD 2 = provisioning seed (label OSPHERESEED). Disks on pvscsi:
#   sda NEST_DISK_GB (install target) | sdb NEST_EXTRA_GB (ZFS pool) | sdc NEST_EXTRA_GB (Ceph OSD)
# Env: GOVC_URL/GOVC_USERNAME/GOVC_PASSWORD/GOVC_INSECURE, NEST_DS (datastore), NEST_NET (port group),
#      NEST_CPUS (8), NEST_MEM_MB (24576), NEST_DISK_GB (32), NEST_EXTRA_GB (20; 0 = no extra disks)
set -euo pipefail
DS="${NEST_DS:-datastore2}"; NET="${NEST_NET:-VM Network}"; DIR="opensphere-nest"
CPUS="${NEST_CPUS:-8}"; MEM="${NEST_MEM_MB:-24576}"; DISK="${NEST_DISK_GB:-32}"; EXTRA="${NEST_EXTRA_GB:-20}"
VMS=(osphere-nest-a osphere-nest-b)

power_state() { govc vm.info -json "$1" | grep -o '"powerState": *"[a-zA-Z]*"' | head -1 | cut -d'"' -f4; }

case "${1:-}" in
  up)
    ISO="$2"; SEEDS=("$3" "$4")
    for v in "${VMS[@]}"; do
      if govc vm.info "$v" 2>/dev/null | grep -q "^Name:"; then echo "refusing: $v already exists" >&2; exit 2; fi
    done
    govc datastore.mkdir -ds "$DS" -p "$DIR"
    govc datastore.upload -ds "$DS" "$ISO" "$DIR/opensphere.iso"
    for i in 0 1; do
      v="${VMS[$i]}"
      govc datastore.upload -ds "$DS" "${SEEDS[$i]}" "$DIR/seed-${v##*-}.iso"
      govc vm.create -on=false -g ubuntu64Guest -c "$CPUS" -m "$MEM" -firmware efi -disk.controller pvscsi \
        -disk "${DISK}GB" -net "$NET" -net.adapter vmxnet3 -ds "$DS" "$v"
      if [ "$EXTRA" != 0 ]; then
        govc vm.disk.create -vm "$v" -ds "$DS" -name "$v/zfs-disk" -size "${EXTRA}G"
        govc vm.disk.create -vm "$v" -ds "$DS" -name "$v/ceph-disk" -size "${EXTRA}G"
      fi
      govc vm.change -vm "$v" -nested-hv-enabled=true
      govc device.cdrom.add -vm "$v" >/dev/null
      govc device.cdrom.add -vm "$v" >/dev/null
      mapfile -t CDS < <(govc device.ls -vm "$v" | awk '/^cdrom-/{print $1}')
      govc device.cdrom.insert -vm "$v" -device "${CDS[0]}" "[$DS] $DIR/opensphere.iso"
      govc device.cdrom.insert -vm "$v" -device "${CDS[1]}" "[$DS] $DIR/seed-${v##*-}.iso"
      govc device.connect -vm "$v" "${CDS[0]}" "${CDS[1]}"
      govc device.boot -vm "$v" -order cdrom,disk -delay 0 -firmware efi -secure
      govc vm.power -on "$v"
      echo "$v: created and powered on (${CPUS} vCPU, ${MEM} MiB, ${DISK}+${EXTRA}+${EXTRA} GB, nested HV, EFI Secure Boot)"
    done ;;
  boot-disk)
    # a seeded install powers the VM off when it is done; then boot the installed disk (CDs stay attached:
    # an installed host never reinstalls itself)
    for v in "${VMS[@]}"; do
      for _ in $(seq 1 180); do [ "$(power_state "$v")" = poweredOff ] && break; sleep 5; done
      [ "$(power_state "$v")" = poweredOff ] || { echo "$v did not power off after install (still $(power_state "$v"))" >&2; exit 3; }
      govc device.boot -vm "$v" -order disk -delay 0 -firmware efi -secure
      govc vm.power -on "$v"
      echo "$v: install finished, booting the installed disk"
    done ;;
  macs)
    for v in "${VMS[@]}"; do
      mac="$(govc device.info -vm "$v" -json ethernet-0 | grep -o '"macAddress": *"[^"]*"' | cut -d'"' -f4)"
      printf '%s=%s ' "${v##*-}" "$mac"
    done; echo ;;
  down)
    for v in "${VMS[@]}"; do
      govc vm.info "$v" 2>/dev/null | grep -q "^Name:" || continue
      govc vm.power -off -force "$v" >/dev/null 2>&1 || true
      govc vm.destroy "$v" && echo "$v destroyed"
    done
    govc datastore.rm -ds "$DS" -f "$DIR" 2>/dev/null && echo "[$DS] $DIR removed" || true ;;
  *) echo "usage: $0 up <iso> <seed-a> <seed-b> | boot-disk | macs | down" >&2; exit 2 ;;
esac
