#!/usr/bin/env bash
# Build the OpenSphere lab test guest: distro kernel + busybox initramfs whose /init
#   - prints "OSGUEST tick=<n> up=<uptime>" on the serial console every 200 ms (RAM-resident counter)
#   - persists <n> to sector 0 of /dev/vda with fsync on every tick and resumes from it on boot
#   - optionally pings a peer (osping=<ip>) every 100 ms: "OSPING ok|fail seq=<s>"
#   - optionally churns osdirty=<MiB> of tmpfs memory to exercise live-migration convergence
# Kernel args: osip=<cidr> osping=<ip> osdirty=<MiB>
# Usage (inside the lab image): build-test-guest.sh <out-dir>
set -euo pipefail
OUT="${1:-/out}"
mkdir -p "$OUT"
KVER="$(ls /lib/modules | sort -V | tail -1)"
ROOT="$(mktemp -d)"
trap 'rm -rf "$ROOT"' EXIT

mkdir -p "$ROOT"/{bin,sbin,proc,sys,dev,tmp,www,lib/modules/"$KVER"}
cp /bin/busybox "$ROOT/bin/busybox"
# virtio + virtio_ring are modules (not built in) on newer Debian 6.1 kernels; without them virtio_pci cannot load.
for m in virtio virtio_ring virtio_pci_legacy_dev virtio_pci_modern_dev virtio_pci virtio_blk failover net_failover virtio_net; do
  f="$(find /lib/modules/"$KVER" -name "${m}.ko*" | head -1)"
  [ -n "$f" ] || continue
  mkdir -p "$ROOT/$(dirname "$f")"
  cp "$f" "$ROOT/$f"
done
cp /lib/modules/"$KVER"/modules.{order,builtin,builtin.modinfo} "$ROOT/lib/modules/$KVER/" 2>/dev/null || true
# GUEST_QGA=1: bundle the real qemu-ga (from qemu-guest-agent) and its shared libraries, plus virtio_console,
# so in-guest exec and static-IP changes can be tested against the actual agent rather than a fake.
if [ "${GUEST_QGA:-0}" = 1 ]; then
  command -v qemu-ga >/dev/null || { apt-get update -qq && apt-get install -y -qq qemu-guest-agent; } >/dev/null
  QGA="$(command -v qemu-ga)"
  mkdir -p "$ROOT/usr/bin"; cp "$QGA" "$ROOT/usr/bin/qemu-ga"
  ldd "$QGA" | grep -o '/[^ ]*' | while read -r lib; do mkdir -p "$ROOT$(dirname "$lib")"; cp -L "$lib" "$ROOT$lib"; done
  f="$(find /lib/modules/"$KVER" -name "virtio_console.ko*" | head -1)"
  [ -n "$f" ] && { mkdir -p "$ROOT/$(dirname "$f")"; cp "$f" "$ROOT/$f"; }
fi
depmod -b "$ROOT" "$KVER"

cat > "$ROOT/init" <<'EOF'
#!/bin/busybox sh
/bin/busybox --install -s /bin
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev; mount -t tmpfs tmp /tmp
for m in virtio_pci virtio_blk virtio_net virtio_console; do modprobe $m 2>/dev/null; done
if [ -x /usr/bin/qemu-ga ]; then
  ( for i in $(seq 1 50); do
      for p in /sys/class/virtio-ports/*; do
        [ "$(cat "$p/name" 2>/dev/null)" = org.qemu.guest_agent.0 ] || continue
        echo "OSGUEST qga on /dev/$(basename "$p")"
        exec /usr/bin/qemu-ga -m virtio-serial -p "/dev/$(basename "$p")" -t /tmp
      done; sleep 0.2
    done; echo "OSGUEST qga: no guest-agent port" ) &
fi
arg() { tr ' ' '\n' < /proc/cmdline | sed -n "s/^$1=//p" | head -1; }
IP="$(arg osip)"; PING="$(arg osping)"; DIRTY="$(arg osdirty)"
for i in 1 2 3 4 5 6 7 8 9 10; do [ -b /dev/vda ] && break; sleep 0.2; done
n="$(dd if=/dev/vda bs=512 count=1 2>/dev/null | tr -cd '0-9' | head -c 18)"
[ -n "$n" ] || n=0
echo "OSGUEST boot resume=$n kernel=$(uname -r)"
if [ -n "$IP" ]; then
  ip link set lo up; ip link set eth0 up; ip addr add "$IP" dev eth0
  echo "opensphere-guest $IP" > /www/index.html
  httpd -p 80 -h /www
  echo "OSGUEST net $IP mac=$(cat /sys/class/net/eth0/address)"
fi
if [ -n "$PING" ]; then
  ( s=0; while true; do s=$((s+1)); if ping -c 1 -W 1 "$PING" >/dev/null 2>&1; then echo "OSPING ok seq=$s"; else echo "OSPING fail seq=$s"; fi; sleep 0.1; done ) &
fi
if [ -n "$DIRTY" ]; then
  ( while true; do dd if=/dev/urandom of=/tmp/churn bs=1M count="$DIRTY" 2>/dev/null; done ) &
  echo "OSGUEST dirtying ${DIRTY}MiB continuously"
fi
while true; do
  n=$((n+1))
  printf '%s\n' "$n" | dd of=/dev/vda bs=512 count=1 conv=notrunc,fsync 2>/dev/null
  echo "OSGUEST tick=$n up=$(cut -d' ' -f1 /proc/uptime)"
  sleep 0.2
done
EOF
chmod +x "$ROOT/init"
( cd "$ROOT" && find . | cpio -o -H newc --quiet | gzip -9 ) > "$OUT/guest-initrd"
cp "/boot/vmlinuz-$KVER" "$OUT/guest-vmlinuz"
ls -la "$OUT"/guest-*
