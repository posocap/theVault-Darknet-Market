#!/bin/sh
# Run the end-to-end test in a disposable rootless podman container.
#
#   tests/integration/run.sh debian            Debian 13 (trixie)
#   tests/integration/run.sh debian12          Debian 12 (bookworm)
#   tests/integration/run.sh ubuntu            Ubuntu 24.04
#   tests/integration/run.sh fedora            Fedora 43
#   tests/integration/run.sh rocky             Rocky Linux 9 (EPEL path)
#   tests/integration/run.sh arch              Arch Linux
#   tests/integration/run.sh alpine            Alpine Linux (OpenRC)
#
# Needs: podman (rootless is fine) and Internet access (tor bootstraps for real).
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
TARGET=${1:?usage: run.sh debian|debian12|ubuntu|fedora|rocky|arch|alpine}
KEEP=${KEEP:-0}

case "$TARGET" in
  debian)   FILE=debian; BASE=docker.io/library/debian:trixie-slim ;;
  debian12) FILE=debian; BASE=docker.io/library/debian:bookworm-slim ;;
  ubuntu)   FILE=debian; BASE=docker.io/library/ubuntu:24.04 ;;
  fedora)   FILE=fedora; BASE=registry.fedoraproject.org/fedora:43 ;;
  rocky)    FILE=rocky;  BASE= ;;
  arch)     FILE=arch;   BASE= ;;
  alpine)   FILE=alpine; BASE= ;;
  *) echo "unknown target $TARGET" >&2; exit 2 ;;
esac

IMAGE=onionlab-test-$TARGET
NAME=onionlab-e2e-$TARGET-$$
podman build -q -t "$IMAGE" ${BASE:+--build-arg BASE=$BASE} -f "$HERE/Containerfile.$FILE" "$HERE" >/dev/null
# NET_ADMIN and SYS_ADMIN are namespaced in rootless podman: they only affect the
# container. A real VPS gives systemd full capabilities; a rootless container
# needs SYS_ADMIN for systemd to set up the units' sandbox namespaces.
podman run -d --name "$NAME" --systemd=always --cap-add NET_ADMIN --cap-add SYS_ADMIN "$IMAGE" >/dev/null
cleanup() { [ "$KEEP" = 1 ] || podman rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

# Copy (not bind-mount) the repo so host SELinux labels are never touched.
tmp=$(mktemp -d)
git -C "$REPO" ls-files -co --exclude-standard -z | (cd "$REPO" && xargs -0 tar cf - --no-recursion) \
  | tar xf - -C "$tmp"
podman cp "$tmp/." "$NAME:/src"
rm -rf "$tmp"
# WITH_BUNDLE=1: ship ./bundle and remove every system package source first,
# so the install can only succeed if it needs no package downloads at all.
BUNDLE_PUBKEY=
if [ "${WITH_BUNDLE:-0}" = 1 ]; then
  # Sign a copy with a throwaway key, as the operator would with theirs; the
  # test server trusts that key (e2e.sh adds it to authorized_keys).
  sb=$(mktemp -d)
  cp -r "${BUNDLE:-$REPO/bundle}" "$sb/bundle"
  rm -f "$sb/bundle/"*.sig
  ssh-keygen -q -t ed25519 -N "" -f "$sb/key"
  for f in manifest.json SHA256SUMS; do
    ssh-keygen -q -Y sign -f "$sb/key" -n package-bundle "$sb/bundle/$f"
  done
  BUNDLE_PUBKEY=$(cut -d' ' -f1,2 "$sb/key.pub")
  podman cp "$sb/bundle" "$NAME:/src/bundle"
  rm -rf "$sb"
  podman exec "$NAME" sh -c 'rm -f /etc/apt/sources.list /etc/apt/sources.list.d/* \
    /etc/yum.repos.d/*.repo; rm -rf /var/lib/apt/lists/*'
fi

if [ "$FILE" = alpine ]; then
  sleep 5   # busybox init + openrc default runlevel
  podman exec "$NAME" sh /src/tests/integration/e2e-openrc.sh
  exit
fi
i=0
until podman exec "$NAME" systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded'; do
  i=$((i + 1)); [ $i -lt 60 ] || { echo "container systemd did not start" >&2; exit 1; }; sleep 1
done
# Without a bundle the installer refuses unless told to fetch directly.
[ "${WITH_BUNDLE:-0}" = 1 ] || EXTRA_INSTALL_ARGS="--allow-direct ${EXTRA_INSTALL_ARGS:-}"
# Rootless containers cannot apply every sandbox option.
EXTRA_INSTALL_ARGS="--allow-weaker ${EXTRA_INSTALL_ARGS:-}"
podman exec -e EXTRA_INSTALL_ARGS="${EXTRA_INSTALL_ARGS:-}" -e BUNDLE_PUBKEY="$BUNDLE_PUBKEY" \
  "$NAME" sh /src/tests/integration/e2e.sh
