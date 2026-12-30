#!/usr/bin/env bash
# Test-boot an OpenSphere host ISO in nested QEMU/KVM and record evidence.
#   1. live boot from virtual CD-ROM through firmware + GRUB  -> hostd /host/v1/health answers
#   2. unattended install to a blank virtio disk              -> installer completes, VM powers off
#   3. cold boot from the installed disk only (no CD)         -> hostd /host/v1/health answers
# x86_64 runs stages 1 and 3 under both SeaBIOS and OVMF; arm64 uses AAVMF (UEFI only).
#
# Usage: test-boot-iso.sh <iso> [workdir]       (needs qemu-system-*, qemu-img, xorriso, curl, /dev/kvm)
set -euo pipefail
ISO="$(readlink -f "$1")"
WORK="$(mkdir -p "${2:-/tmp/opensphere-boot-test}" && cd "${2:-/tmp/opensphere-boot-test}" && pwd)"
HOST_ARCH="$(uname -m)"
# OPENSPHERE_TEST_ARCH=x86_64|aarch64 tests a foreign-arch ISO under TCG emulation.
ARCH="${OPENSPHERE_TEST_ARCH:-$HOST_ARCH}"
TIMEOUT_BOOT="${OPENSPHERE_BOOT_TIMEOUT:-600}"
TIMEOUT_INSTALL="${OPENSPHERE_INSTALL_TIMEOUT:-1200}"
MEM="${OPENSPHERE_TEST_MEM:-3072}"
PORT_BASE="${OPENSPHERE_TEST_PORT:-18445}"
RESULTS="$WORK/results.txt"
: > "$RESULTS"

ACCEL="tcg"; [ -w /dev/kvm ] && [ "$ARCH" = "$HOST_ARCH" ] && ACCEL="kvm"
# Heterogeneous arm64 SoCs (e.g. GB10 X925+A725): keep vCPUs on one core type (see hostd kvmCpuAffinity).
PIN=()
if [ "$ARCH" = "aarch64" ] && [ "$ACCEL" = kvm ]; then
  # Group by MIDR (core type) only; cpu_capacity varies between cores of the same type.
  declare -A cpus_of=() cap_of=()
  for c in $(seq 0 $(( $(nproc --all) - 1 ))); do
    m="$(cat /sys/devices/system/cpu/cpu$c/regs/identification/midr_el1 2>/dev/null || true)"
    cap="$(cat /sys/devices/system/cpu/cpu$c/cpu_capacity 2>/dev/null || echo 0)"
    [ -n "$m" ] || continue
    cpus_of[$m]+="$c,"
    [ "${cap_of[$m]:-0}" -ge "$cap" ] || cap_of[$m]="$cap"
  done
  if [ "${#cpus_of[@]}" -gt 1 ]; then
    best=""
    for m in "${!cpus_of[@]}"; do
      if [ -z "$best" ] || [ "${cap_of[$m]}" -gt "${cap_of[$best]}" ]; then best="$m"; fi
    done
    PIN=(taskset -c "${cpus_of[$best]%,}")
    echo "heterogeneous cores: pinning QEMU to ${cpus_of[$best]%,} (MIDR $best, capacity ${cap_of[$best]})"
  fi
fi
if [ "$ARCH" = "aarch64" ]; then
  QEMU=("${PIN[@]}" qemu-system-aarch64 -machine "virt,accel=${ACCEL}$([ "$ACCEL" = kvm ] && echo ,gic-version=host)" -cpu "$([ "$ACCEL" = kvm ] && echo host || echo cortex-a72)")
  UEFI_CODE="$(ls /usr/share/AAVMF/AAVMF_CODE.fd /usr/share/qemu-efi-aarch64/QEMU_EFI.fd 2>/dev/null | head -1)"
  UEFI_VARS_TEMPLATE="$(ls /usr/share/AAVMF/AAVMF_VARS.fd 2>/dev/null | head -1)"
  FIRMWARES=(uefi)
  # Secure Boot: AAVMF with Microsoft keys enrolled (variable-store enforcement; arm64 virt needs no SMM)
  [ -f /usr/share/AAVMF/AAVMF_CODE.ms.fd ] && [ -f /usr/share/AAVMF/AAVMF_VARS.ms.fd ] && FIRMWARES+=(uefi-sb)
  CONSOLE="ttyAMA0"
else
  QEMU=(qemu-system-x86_64 -machine "q35,accel=${ACCEL}" -cpu "$([ "$ACCEL" = kvm ] && echo host || echo max)")
  UEFI_CODE="$(ls /usr/share/OVMF/OVMF_CODE_4M.fd /usr/share/OVMF/OVMF_CODE.fd 2>/dev/null | head -1)"
  UEFI_VARS_TEMPLATE="$(ls /usr/share/OVMF/OVMF_VARS_4M.fd /usr/share/OVMF/OVMF_VARS.fd 2>/dev/null | head -1)"
  FIRMWARES=(bios uefi)
  [ -f /usr/share/OVMF/OVMF_CODE_4M.secboot.fd ] && [ -f /usr/share/OVMF/OVMF_VARS_4M.ms.fd ] && FIRMWARES+=(uefi-sb)
  CONSOLE="ttyS0"
fi

log() { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$RESULTS"; }

firmware_args() { # $1=bios|uefi|uefi-sb $2=tag
  if [ "$1" = "uefi-sb" ] && [ "$ARCH" = "aarch64" ]; then
    cp /usr/share/AAVMF/AAVMF_VARS.ms.fd "$WORK/vars-$2.fd"
    echo "-drive if=pflash,format=raw,readonly=on,file=/usr/share/AAVMF/AAVMF_CODE.ms.fd -drive if=pflash,format=raw,file=$WORK/vars-$2.fd"
    return
  fi
  if [ "$1" = "uefi-sb" ]; then
    # Secure Boot enforced: SMM-protected OVMF with Microsoft keys enrolled (what OEM servers ship with)
    cp /usr/share/OVMF/OVMF_VARS_4M.ms.fd "$WORK/vars-$2.fd"
    echo "-machine smm=on -global driver=cfi.pflash01,property=secure,value=on -drive if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd -drive if=pflash,format=raw,unit=1,file=$WORK/vars-$2.fd"
    return
  fi
  if [ "$1" = "uefi" ]; then
    cp "$UEFI_VARS_TEMPLATE" "$WORK/vars-$2.fd"
    echo "-drive if=pflash,format=raw,readonly=on,file=$UEFI_CODE -drive if=pflash,format=raw,file=$WORK/vars-$2.fd"
  fi
}

wait_health() { # $1=port $2=pid $3=timeout -> prints health JSON
  local deadline=$(( $(date +%s) + $3 ))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    kill -0 "$2" 2>/dev/null || { echo "QEMU exited"; return 1; }
    if out="$(curl -fsS --max-time 3 "http://127.0.0.1:$1/host/v1/health" 2>/dev/null)"; then echo "$out"; return 0; fi
    sleep 3
  done
  echo "timeout"; return 1
}

boot_and_check() { # $1=tag $2=firmware $3...=extra qemu args
  local tag="$1" fw="$2"; shift 2
  local port=$((PORT_BASE++))
  local t0; t0=$(date +%s)
  # shellcheck disable=SC2046
  "${QEMU[@]}" -smp 2 -m "$MEM" $(firmware_args "$fw" "$tag") \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:${port}-:8445" -device virtio-net-pci,netdev=n0,romfile= \
    -serial "file:$WORK/serial-$tag.log" -display none -monitor none "$@" &
  local pid=$!
  local health
  if health="$(wait_health "$port" "$pid" "$TIMEOUT_BOOT")"; then
    if [ "$fw" = "uefi-sb" ] && ! echo "$health" | grep -q '"secure_boot":true'; then
      log "FAIL $tag ($fw): booted but hostd reports secure_boot != true :: $(echo "$health" | grep -o '"secure_boot":[a-z]*')"
      kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null || true
      return 1
    fi
    local seeded=""
    if [ "${SEED_CHECK:-0}" = 1 ]; then
      local code
      code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -H "Authorization: Bearer $SEED_TOKEN" "http://127.0.0.1:$port/host/v1/vms")"
      if [ "$code" != 200 ]; then
        log "FAIL $tag ($fw): provisioning seed not applied (authenticated call with seed token -> HTTP $code)"
        kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null || true
        return 1
      fi
      seeded=", seed token accepted"
    fi
    log "PASS $tag ($fw): hostd healthy after $(( $(date +%s) - t0 ))s$( [ "$fw" = uefi-sb ] && echo ' with UEFI Secure Boot ENFORCED (secure_boot=true)')$seeded :: $(echo "$health" | head -c 300)"
    kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null || true
    return 0
  fi
  log "FAIL $tag ($fw): $health; serial tail:"; tail -n 25 "$WORK/serial-$tag.log" | tee -a "$RESULTS"
  kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null || true
  return 1
}

FAILS=0
SEED_TOKEN="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
log "ISO: $ISO ($(du -h "$ISO" | cut -f1)) sha256=$(sha256sum "$ISO" | cut -c1-16)… arch=$ARCH accel=$ACCEL"

CD_ARGS=(-drive "if=none,id=cd0,format=raw,media=cdrom,readonly=on,file=$ISO" -device virtio-scsi-pci,id=scsi0 -device scsi-cd,drive=cd0,bootindex=0)
# Installer run boots via -kernel (x86 registers its linuxboot ROM at bootindex 0): attach the CD without one.
CD_DATA_ARGS=(-drive "if=none,id=cd0,format=raw,media=cdrom,readonly=on,file=$ISO" -device virtio-scsi-pci,id=scsi0 -device scsi-cd,drive=cd0)

# 1. live boot from CD through firmware + GRUB (default menu entry)
for fw in "${FIRMWARES[@]}"; do
  # Provisioning seed attached as a USB disk (how BMC virtual media presents it): the live system must
  # install its hostd token, proven by an authenticated API call in boot_and_check.
  rm -f "$WORK/seed-$fw.img"
  mformat -i "$WORK/seed-$fw.img" -C -f 1440 -v OSPHERESEED :: >/dev/null
  printf 'OPENSPHERE_HOSTD_TOKEN=%s\nOPENSPHERE_HOSTD_PORT=8445\n' "$SEED_TOKEN" > "$WORK/hostd.env"
  mcopy -i "$WORK/seed-$fw.img" "$WORK/hostd.env" ::hostd.env
  SEED_CHECK=1 boot_and_check "live-$fw" "$fw" "${CD_ARGS[@]}" -device qemu-xhci,id=seedusb \
    -drive "if=none,id=seed,format=raw,file=$WORK/seed-$fw.img" -device usb-storage,bus=seedusb.0,drive=seed || FAILS=$((FAILS + 1))
done

# 2. unattended install: kernel/initrd taken from the ISO, live root from the CD
osirrox -indev "$ISO" -extract /live/vmlinuz "$WORK/vmlinuz" -extract /live/initrd "$WORK/initrd" >/dev/null 2>&1
rm -f "$WORK/disk.qcow2"; qemu-img create -q -f qcow2 "$WORK/disk.qcow2" 16G
t0=$(date +%s)
INSTALL_FW="${FIRMWARES[-1]}"
# QEMU's -kernel hand-off cannot satisfy Secure Boot (the firmware trusts Microsoft's CA, the kernel is
# Canonical-signed and is trusted only via shim); the installed disk is re-checked under Secure Boot below.
[ "$INSTALL_FW" = "uefi-sb" ] && INSTALL_FW="uefi"
INSTALL_FW_ARGS="$(firmware_args "$INSTALL_FW" install)"
if [ "$ARCH" = "aarch64" ]; then
  # AAVMF faults on QEMU's -kernel hand-off; use direct (device-tree) kernel boot for the installer run.
  # Stage 1 already covered firmware -> GRUB -> kernel; stage 3 boots the installed disk through UEFI.
  INSTALL_FW="direct-kernel"; INSTALL_FW_ARGS=""
fi
# shellcheck disable=SC2086
timeout "$TIMEOUT_INSTALL" "${QEMU[@]}" -smp 2 -m "$MEM" $INSTALL_FW_ARGS \
  -kernel "$WORK/vmlinuz" -initrd "$WORK/initrd" \
  -append "boot=live components console=$CONSOLE,115200n8 opensphere.autoinstall=/dev/vda" \
  "${CD_DATA_ARGS[@]}" -drive "if=none,id=hd0,format=qcow2,file=$WORK/disk.qcow2" -device virtio-blk-pci,drive=hd0 \
  -netdev user,id=n0 -device virtio-net-pci,netdev=n0,romfile= \
  -serial "file:$WORK/serial-install.log" -display none -monitor none -no-reboot || true
if grep -q "OPENSPHERE_INSTALL_COMPLETE" "$WORK/serial-install.log"; then
  log "PASS install ($INSTALL_FW): $(grep -o 'OPENSPHERE_INSTALL_COMPLETE.*' "$WORK/serial-install.log" | head -1 | tr -d '\r') in $(( $(date +%s) - t0 ))s"
else
  log "FAIL install: no completion marker; serial tail:"; tail -n 40 "$WORK/serial-install.log" | tee -a "$RESULTS"
  FAILS=$((FAILS + 1))
fi

# 3. cold boot from the installed disk only
for fw in "${FIRMWARES[@]}"; do
  cp "$WORK/disk.qcow2" "$WORK/disk-$fw.qcow2"
  boot_and_check "disk-$fw" "$fw" -drive "if=none,id=hd0,format=qcow2,file=$WORK/disk-$fw.qcow2" -device virtio-blk-pci,drive=hd0,bootindex=0 \
    || FAILS=$((FAILS + 1))
done

log "RESULT: $FAILS failure(s)"
exit "$FAILS"
