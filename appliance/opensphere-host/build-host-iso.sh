#!/usr/bin/env bash
# OpenSphere Hypervisor 3.0 — Bootable Bare-Metal ISO Builder (Clean-Room MIT)
#
# Builds a hybrid BIOS + UEFI bootable live/installer ISO (`opensphere-host-3.0-<arch>.iso`):
#   * Ubuntu 24.04 (noble) rootfs with the generic kernel, KVM/QEMU, OVMF, nftables, Open vSwitch
#   * Node.js 24 + opensphere-hostd (systemd) + DCUI on tty1, serial console on ttyS0
#   * `opensphere-install` disk installer (interactive, or unattended via `opensphere.autoinstall=<disk>`)
#   * SHA256SUMS plus an optional detached signature (OPENSPHERE_SIGNING_KEY=<PEM private key>)
#
# Run as root on Ubuntu/Debian, or use `build-iso-in-docker.sh` (privileged container).
# Build-host packages: debootstrap squashfs-tools xorriso grub-pc-bin grub-efi-amd64-bin mtools curl openssl
set -euo pipefail

ARCH="${1:-$(dpkg --print-architecture 2>/dev/null || echo amd64)}"
OUT_DIR="${2:-$(pwd)/dist-iso}"
SUITE="${OPENSPHERE_OS_SUITE:-noble}"
MIRROR="${OPENSPHERE_MIRROR:-http://archive.ubuntu.com/ubuntu}"
NODE_MAJOR="${OPENSPHERE_NODE_MAJOR:-24}"
WITH_FIRMWARE="${OPENSPHERE_WITH_FIRMWARE:-1}"
VERSION="3.0"

case "$ARCH" in
  # shim-signed (Microsoft-signed) + grub-efi-amd64-signed (Canonical-signed) give a UEFI Secure Boot chain
  amd64) NODE_ARCH="x64"; QEMU_PKGS="qemu-system-x86 ovmf"; GRUB_PKGS="grub-pc-bin grub-efi-amd64-bin grub-efi-amd64-signed shim-signed sbsigntool" ;;
  arm64) NODE_ARCH="arm64"; QEMU_PKGS="qemu-system-arm qemu-efi-aarch64"; GRUB_PKGS="grub-efi-arm64-bin grub-efi-arm64-signed shim-signed sbsigntool"
         MIRROR="${OPENSPHERE_MIRROR:-http://ports.ubuntu.com/ubuntu-ports}" ;;
  *) echo "unsupported arch: $ARCH" >&2; exit 2 ;;
esac
[[ "$SUITE" =~ ^[a-z][a-z0-9-]{1,31}$ ]] || { echo "invalid OPENSPHERE_OS_SUITE: $SUITE" >&2; exit 2; }
[[ "$NODE_MAJOR" =~ ^[0-9]{2}$ ]] || { echo "invalid OPENSPHERE_NODE_MAJOR: $NODE_MAJOR" >&2; exit 2; }
[[ "$MIRROR" =~ ^https?://[A-Za-z0-9._:/-]+$ ]] || { echo "invalid OPENSPHERE_MIRROR: $MIRROR" >&2; exit 2; }

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HOST_DIR="$REPO_ROOT/appliance/opensphere-host"
WORK_DIR="$(mktemp -d /tmp/opensphere-iso.XXXXXX)"
ROOTFS="$WORK_DIR/rootfs"
ISO_ROOT="$WORK_DIR/iso"
ISO_NAME="opensphere-host-${VERSION}-${ARCH}.iso"

cleanup() {
  for m in dev/pts dev proc sys run; do umount -lf "$ROOTFS/$m" 2>/dev/null || true; done
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

mkdir -p "$OUT_DIR" "$ROOTFS" "$ISO_ROOT/live" "$ISO_ROOT/boot/grub"

echo "[1/7] debootstrap ${SUITE} (${ARCH}) from ${MIRROR}"
debootstrap --arch="$ARCH" --variant=minbase --components=main,universe "$SUITE" "$ROOTFS" "$MIRROR"

cat > "$ROOTFS/etc/apt/sources.list" <<EOF
deb ${MIRROR} ${SUITE} main universe
deb ${MIRROR} ${SUITE}-updates main universe
deb ${MIRROR} ${SUITE}-security main universe
EOF
cp /etc/resolv.conf "$ROOTFS/etc/resolv.conf"
for m in dev dev/pts proc sys run; do mkdir -p "$ROOTFS/$m"; mount --bind "/$m" "$ROOTFS/$m"; done
# Keep services from starting inside the build chroot.
printf '#!/bin/sh\nexit 101\n' > "$ROOTFS/usr/sbin/policy-rc.d"; chmod +x "$ROOTFS/usr/sbin/policy-rc.d"

FIRMWARE_PKG=""
[ "$WITH_FIRMWARE" = "1" ] && FIRMWARE_PKG="linux-firmware"

echo "[2/7] Installing kernel, live-boot, KVM/QEMU, nftables, OVS and installer tooling"
chroot "$ROOTFS" /bin/bash -euc "
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y --no-install-recommends \
    linux-image-generic initramfs-tools live-boot live-boot-initramfs-tools \
    systemd-sysv systemd-resolved udev dbus kmod iproute2 iputils-ping ethtool pciutils netplan.io \
    openssh-server ca-certificates curl xz-utils less nano ipmitool smartmontools lldpd \
    qemu-utils nftables openvswitch-switch bridge-utils nfs-common open-iscsi multipath-tools nvme-cli \
    qemu-block-extra zfsutils-linux lvm2 lvm2-lockd sanlock mdadm cryptsetup tpm2-tools swtpm swtpm-tools frr \
    ceph-common ceph-mon ceph-mgr ceph-osd ceph-volume python3-setuptools \
    gdisk parted dosfstools e2fsprogs squashfs-tools rsync efibootmgr grub2-common \
    ${QEMU_PKGS} ${GRUB_PKGS} ${FIRMWARE_PKG}
  # arm64: USB mass storage (BMC virtual media, USB seed sticks), uas and most server NIC drivers live in
  # linux-modules-extra, which linux-image-generic does not pull in on arm64
  if [ \"\$(dpkg --print-architecture)\" = arm64 ]; then
    apt-get install -y --no-install-recommends \"linux-modules-extra-\$(ls /lib/modules | sort -V | tail -1)\"
  fi
  apt-get clean
  rm -rf /var/lib/apt/lists/*
"

echo "[3/7] Installing Node.js ${NODE_MAJOR} (SHA-256 verified) and opensphere-hostd"
NODE_BASE="https://nodejs.org/dist/latest-v${NODE_MAJOR}.x"
SHASUMS_FILE="$WORK_DIR/SHASUMS256.txt"
curl -fsSL "$NODE_BASE/SHASUMS256.txt" -o "$SHASUMS_FILE"
NODE_TAR="$(awk -v a="linux-${NODE_ARCH}.tar.xz" '$2 ~ a"$" {print $2; exit}' "$SHASUMS_FILE")"
NODE_SHA="$(awk -v f="$NODE_TAR" '$2 == f {print $1; exit}' "$SHASUMS_FILE")"
[[ "$NODE_TAR" =~ ^node-v[0-9]+\.[0-9]+\.[0-9]+-linux-(x64|arm64)\.tar\.xz$ ]] || { echo "unexpected Node tarball name: ${NODE_TAR:-empty}" >&2; exit 1; }
[[ "$NODE_SHA" =~ ^[0-9a-f]{64}$ ]] || { echo "unexpected Node SHA-256 digest: ${NODE_SHA:-empty}" >&2; exit 1; }
curl -fsSL "$NODE_BASE/$NODE_TAR" -o "$WORK_DIR/$NODE_TAR"
echo "$NODE_SHA  $WORK_DIR/$NODE_TAR" | sha256sum -c -
tar -xJf "$WORK_DIR/$NODE_TAR" -C "$ROOTFS/usr/local" --no-same-owner --strip-components=1 --exclude='*/include' --exclude='*/share/doc'

mkdir -p "$ROOTFS/opt/opensphere/apps"
cp -a "$REPO_ROOT/apps/hostd" "$ROOTFS/opt/opensphere/apps/"
cat > "$ROOTFS/opt/opensphere/package.json" <<'EOF'
{ "name": "opensphere-host", "version": "3.0.0", "private": true, "type": "module", "license": "MIT" }
EOF
cp -a "$REPO_ROOT/tsconfig.json" "$ROOTFS/opt/opensphere/"
chroot "$ROOTFS" /bin/bash -euc "cd /opt/opensphere && /usr/local/bin/npm install --no-audit --no-fund --omit=optional tsx@4 && /usr/local/bin/npm cache clean --force"

install -m 0755 "$HOST_DIR/rootfs/opensphere-install" "$ROOTFS/usr/local/sbin/opensphere-install"
install -m 0755 "$HOST_DIR/rootfs/opensphere-firstboot" "$ROOTFS/usr/local/sbin/opensphere-firstboot"
install -m 0755 "$HOST_DIR/rootfs/opensphere-datastores" "$ROOTFS/usr/local/sbin/opensphere-datastores"
# The provisioning seed arrives as USB mass storage (BMC virtual media, USB stick): load the drivers explicitly
# instead of relying on modalias autoload, which did not happen on arm64 live boots.
mkdir -p "$ROOTFS/etc/modules-load.d"
printf '# OpenSphere: provisioning seed over USB mass storage\nusb-storage\nuas\n' > "$ROOTFS/etc/modules-load.d/opensphere-seed.conf"

echo "[4/7] Configuring systemd units, networking and consoles"
echo "opensphere-host" > "$ROOTFS/etc/hostname"
printf '127.0.0.1 localhost\n127.0.1.1 opensphere-host\n' > "$ROOTFS/etc/hosts"
rm -f "$ROOTFS/etc/resolv.conf"; ln -s /run/systemd/resolve/stub-resolv.conf "$ROOTFS/etc/resolv.conf"
: > "$ROOTFS/etc/machine-id"   # regenerated per boot (live) / per install
# debootstrap leaves a dbus machine-id behind, and systemd copies it into an empty /etc/machine-id at boot:
# every host booted from this ISO would then share one machine-id -> one DHCP DUID -> one IP lease.
rm -f "$ROOTFS/var/lib/dbus/machine-id"; ln -s /etc/machine-id "$ROOTFS/var/lib/dbus/machine-id"
mkdir -p "$ROOTFS/etc/systemd/network" "$ROOTFS/etc/opensphere" "$ROOTFS/var/lib/opensphere-hostd"
cat > "$ROOTFS/etc/systemd/network/20-opensphere-dhcp.network" <<'EOF'
[Match]
Name=en* eth*

[Network]
DHCP=yes

[DHCPv4]
UseHostname=no
# Identify the host to DHCP by its NIC MAC: unique per machine and stable across reboots. The default
# (DUID from machine-id) changes on every live boot, so a rebooted or fenced host came back on a new IP.
ClientIdentifier=mac
EOF
# Root account stays locked; the console is the DCUI and SSH uses keys only.
mkdir -p "$ROOTFS/etc/ssh/sshd_config.d"
cat > "$ROOTFS/etc/ssh/sshd_config.d/99-opensphere-hardening.conf" <<'EOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
EOF
sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' "$ROOTFS/etc/ssh/sshd_config" || true

install -m 0644 "$HOST_DIR"/rootfs/systemd/*.service "$ROOTFS/etc/systemd/system/"
chroot "$ROOTFS" /bin/bash -euc "
  systemctl enable systemd-networkd systemd-resolved ssh openvswitch-switch \
    opensphere-firstboot opensphere-seed-install opensphere-datastores opensphere-hostd opensphere-dcui opensphere-autoinstall opensphere-installer
  systemctl disable getty@tty1 || true
  update-initramfs -u -k all
"
rm -f "$ROOTFS/usr/sbin/policy-rc.d"
for m in run sys proc dev/pts dev; do umount -lf "$ROOTFS/$m"; done

echo "[5/7] Kernel/initrd extraction and SquashFS (zstd)"
cp "$(ls -1 "$ROOTFS"/boot/vmlinuz-* | sort -V | tail -1)" "$ISO_ROOT/live/vmlinuz"
cp "$(ls -1 "$ROOTFS"/boot/initrd.img-* | sort -V | tail -1)" "$ISO_ROOT/live/initrd"
# /boot stays inside the image: the disk installer copies the kernel from it.
# The API mounts are already unmounted, so proc/sys/dev/run/tmp are kept as (empty) mount points;
# excluding them would leave the booted root without /dev, /proc, ... (switch_root fails).
rm -rf "$ROOTFS"/tmp/* "$ROOTFS"/var/tmp/*
mksquashfs "$ROOTFS" "$ISO_ROOT/live/filesystem.squashfs" -comp zstd -Xcompression-level 15 -noappend -quiet
du -sh "$ISO_ROOT/live/filesystem.squashfs"

echo "[6/7] GRUB (BIOS + UEFI) with serial and VGA terminals"
if [ "$ARCH" = "arm64" ]; then
  # arm64 is UEFI-only; the EFI console is the PL011 UART on QEMU virt and the BMC SOL on servers.
  CONSOLE_ARGS="console=tty0 console=ttyAMA0,115200n8"
  GRUB_TERM="terminal_output console"
else
  CONSOLE_ARGS="console=tty0 console=ttyS0,115200n8"
  GRUB_TERM="serial --unit=0 --speed=115200
terminal_input console serial
terminal_output console serial"
fi
cat > "$ISO_ROOT/boot/grub/grub.cfg" <<EOF
${GRUB_TERM}
set timeout=5
set default=0

menuentry "OpenSphere Hypervisor ${VERSION} (live, DCUI)" {
    linux /live/vmlinuz boot=live components ${CONSOLE_ARGS}
    initrd /live/initrd
}
menuentry "Install OpenSphere Hypervisor ${VERSION} to disk (interactive)" {
    linux /live/vmlinuz boot=live components opensphere.installer ${CONSOLE_ARGS}
    initrd /live/initrd
}
menuentry "OpenSphere Hypervisor ${VERSION} (live, safe graphics)" {
    linux /live/vmlinuz boot=live components nomodeset ${CONSOLE_ARGS}
    initrd /live/initrd
}
EOF

echo "[7/7] Assembling ${OUT_DIR}/${ISO_NAME}"
# UEFI Secure Boot chain on both architectures: shim (Microsoft UEFI CA) -> Canonical-signed CD GRUB ->
# Canonical-signed kernel. amd64 also gets a BIOS El Torito image; arm64 is UEFI-only.
if [ "$ARCH" = "amd64" ]; then EFI_ARCH="x64"; GRUB_SIGNED_DIR="x86_64-efi-signed"; else EFI_ARCH="aa64"; GRUB_SIGNED_DIR="arm64-efi-signed"; fi
EFI_BOOT_NAME="BOOT$(echo "$EFI_ARCH" | tr '[:lower:]' '[:upper:]').EFI"
# find (not ls a b | head): a missing candidate must not trip `set -o pipefail`
SHIM="$(find "$ROOTFS/usr/lib/shim" -maxdepth 1 \( -name "shim${EFI_ARCH}.efi.signed.latest" -o -name "shim${EFI_ARCH}.efi.signed" \) 2>/dev/null | sort -r | head -1)"
MOKM="$(find "$ROOTFS/usr/lib/shim" -maxdepth 1 \( -name "mm${EFI_ARCH}.efi.signed" -o -name "mm${EFI_ARCH}.efi" \) 2>/dev/null | sort -r | head -1)"
GCD="$ROOTFS/usr/lib/grub/${GRUB_SIGNED_DIR}/gcd${EFI_ARCH}.efi.signed"
echo "secure boot chain: shim=${SHIM#$ROOTFS} mok=${MOKM#$ROOTFS} grub=${GCD#$ROOTFS}"
[ -f "$SHIM" ] && [ -f "$GCD" ] || { echo "signed shim/grub not found in rootfs" >&2; exit 1; }
chroot "$ROOTFS" sbverify --list "/boot/$(basename "$(ls -1 "$ROOTFS"/boot/vmlinuz-* | sort -V | tail -1)")" 2>&1 | grep -m1 "issuer" || echo "WARNING: kernel signature not listed"
mkdir -p "$ISO_ROOT/.disk" "$ISO_ROOT/EFI/BOOT"
echo "OpenSphere Hypervisor ${VERSION} (${ARCH})" > "$ISO_ROOT/.disk/info"   # signed CD GRUB locates the medium by this file
cp "$SHIM" "$ISO_ROOT/EFI/BOOT/${EFI_BOOT_NAME}"; cp "$GCD" "$ISO_ROOT/EFI/BOOT/grub${EFI_ARCH}.efi"
[ -n "$MOKM" ] && cp "$MOKM" "$ISO_ROOT/EFI/BOOT/mm${EFI_ARCH}.efi"
# El Torito UEFI image (FAT) carrying the same chain
EFIIMG="$ISO_ROOT/boot/grub/efi.img"
mkfs.vfat -C "$EFIIMG" 10240 >/dev/null
mmd -i "$EFIIMG" ::/EFI ::/EFI/BOOT
mcopy -i "$EFIIMG" "$ISO_ROOT"/EFI/BOOT/* ::/EFI/BOOT/
if [ "$ARCH" = "amd64" ]; then
  # El Torito BIOS image
  mkdir -p "$ISO_ROOT/boot/grub/i386-pc"
  cp -r /usr/lib/grub/i386-pc/. "$ISO_ROOT/boot/grub/i386-pc/"
  grub-mkimage -O i386-pc-eltorito -p /boot/grub -o "$ISO_ROOT/boot/grub/i386-pc/eltorito.img" \
    biosdisk iso9660 part_msdos part_gpt normal configfile linux search search_fs_file echo test ls cat serial terminal
  xorriso -as mkisofs -r -V "OPENSPHERE_${VERSION/./_}" -J -joliet-long -l -iso-level 3 \
    -c boot/boot.cat \
    -b boot/grub/i386-pc/eltorito.img -no-emul-boot -boot-load-size 4 -boot-info-table --grub2-boot-info \
    --grub2-mbr /usr/lib/grub/i386-pc/boot_hybrid.img \
    -eltorito-alt-boot -e boot/grub/efi.img -no-emul-boot -isohybrid-gpt-basdat \
    -o "${OUT_DIR}/${ISO_NAME}" "$ISO_ROOT" 2>&1 | tail -3
else
  # UEFI-only: El Torito EFI image, also appended as a GPT EFI partition so the ISO boots when dd'ed to USB
  xorriso -as mkisofs -r -V "OPENSPHERE_${VERSION/./_}" -J -joliet-long -l -iso-level 3 \
    -e boot/grub/efi.img -no-emul-boot -append_partition 2 0xef "$EFIIMG" -appended_part_as_gpt \
    -o "${OUT_DIR}/${ISO_NAME}" "$ISO_ROOT" 2>&1 | tail -3
fi
cat > "${OUT_DIR}/opensphere-netboot-${ARCH}.ipxe" <<EOF
#!ipxe
# OpenSphere Hypervisor ${VERSION} (${ARCH}) PXE/iPXE Netboot Manifest (MIT)
set base-url \${next-server}/opensphere/${VERSION}/${ARCH}
kernel \${base-url}/vmlinuz boot=live fetch=\${base-url}/filesystem.squashfs components ${CONSOLE_ARGS}
initrd \${base-url}/initrd
boot
EOF
( cd "$OUT_DIR" && sha256sum "$ISO_NAME" > "${ISO_NAME}.SHA256SUMS" && cat "${ISO_NAME}.SHA256SUMS" )
if [ -n "${OPENSPHERE_SIGNING_KEY:-}" ]; then
  openssl pkeyutl -sign -inkey "$OPENSPHERE_SIGNING_KEY" -rawin \
    -in "${OUT_DIR}/${ISO_NAME}.SHA256SUMS" -out "${OUT_DIR}/${ISO_NAME}.SHA256SUMS.sig"
  echo "Signed SHA256SUMS -> ${ISO_NAME}.SHA256SUMS.sig (verify: openssl pkeyutl -verify -pubin -inkey pub.pem -rawin -in <sums> -sigfile <sig>)"
fi
ls -la "${OUT_DIR}/${ISO_NAME}"
echo "DONE: ${OUT_DIR}/${ISO_NAME}"
