#!/usr/bin/env bash
# Build the OpenSphere host ISO inside a privileged Ubuntu 24.04 container (needs only Docker).
# Usage: appliance/opensphere-host/build-iso-in-docker.sh [arch] [out-dir]
#   OPENSPHERE_DOCKER_LIMITS="--cpus 4 --memory 6g"  optional resource caps for shared build hosts
#   OPENSPHERE_SIGNING_KEY=/path/key.pem             optional: sign SHA256SUMS (openssl pkeyutl)
set -euo pipefail
ARCH="${1:-$(dpkg --print-architecture 2>/dev/null || echo amd64)}"
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT_DIR="${2:-$REPO_ROOT/dist-iso}"
mkdir -p "$OUT_DIR"; OUT_DIR="$(cd "$OUT_DIR" && pwd)"
export MSYS_NO_PATHCONV=1

if [ "$ARCH" = "arm64" ]; then GRUB_BUILD_PKGS="grub-efi-arm64-bin"; else GRUB_BUILD_PKGS="grub-pc-bin grub-efi-amd64-bin"; fi

EXTRA=()
if [ -n "${OPENSPHERE_SIGNING_KEY:-}" ]; then
  KEY_ABS="$(cd "$(dirname "$OPENSPHERE_SIGNING_KEY")" && pwd)/$(basename "$OPENSPHERE_SIGNING_KEY")"
  EXTRA+=(-v "$KEY_ABS:/signing-key.pem:ro" -e OPENSPHERE_SIGNING_KEY=/signing-key.pem)
fi
# shellcheck disable=SC2086
# OPENSPHERE_DOCKER_PLATFORM=linux/amd64 builds amd64 on an arm64 host (needs qemu-user binfmt).
docker run --rm --privileged ${OPENSPHERE_DOCKER_PLATFORM:+--platform "$OPENSPHERE_DOCKER_PLATFORM"} ${OPENSPHERE_DOCKER_LIMITS:-} \
  -v "$REPO_ROOT:/src:ro" -v "$OUT_DIR:/out" "${EXTRA[@]}" \
  -e OPENSPHERE_WITH_FIRMWARE="${OPENSPHERE_WITH_FIRMWARE:-0}" \
  -e GRUB_BUILD_PKGS="$GRUB_BUILD_PKGS" \
  ubuntu:24.04 bash -euc '
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends debootstrap squashfs-tools xorriso mtools dosfstools \
      $GRUB_BUILD_PKGS grub-common ca-certificates curl openssl xz-utils >/dev/null
    bash /src/appliance/opensphere-host/build-host-iso.sh "$0" /out
  ' "$ARCH"
