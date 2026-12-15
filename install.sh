#!/bin/sh
# onionlab installer bootstrap.
#
# Ensures a Python >= 3.9 interpreter exists, then hands over to the Python
# installer (admin/onionlab_admin/install.py), which does all the real work.
# POSIX sh on purpose: it must run before anything else is installed.
#
# Usage: sudo ./install.sh [options]      (see: ./install.sh --help)

set -eu

REPO=$(cd "$(dirname "$0")" && pwd)

say() { printf '[onionlab] %s\n' "$*" >&2; }
die() { say "ERROR: $*"; exit 1; }

for arg in "$@"; do
  case "$arg" in -h|--help) NEED_ROOT=0 ;; esac
done
if [ "${NEED_ROOT:-1}" = 1 ] && [ "$(id -u)" -ne 0 ]; then
  die "must run as root: sudo $0 $*"
fi

good_python() {
  "$1" -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' 2>/dev/null
}

find_python() {
  for candidate in python3 python3.13 python3.12 python3.11 python3.10 python3.9; do
    path=$(command -v "$candidate" 2>/dev/null) || continue
    if good_python "$path"; then
      printf '%s\n' "$path"
      return 0
    fi
  done
  return 1
}

install_python() {
  [ -r /etc/os-release ] || die "cannot identify this system (/etc/os-release missing)"
  # shellcheck disable=SC1091
  . /etc/os-release
  say "installing Python 3 (needed by the installer)"
  B="$REPO/bundle"
  if [ -f "$B/manifest.json" ]; then
    # Offline bundle: verify every file, then install only from it. Never
    # fall back to downloading.
    (cd "$B" && sha256sum -c --quiet --strict SHA256SUMS) \
      || die "the offline bundle failed its checksum verification; rebuild it"
    if command -v apt-get >/dev/null 2>&1; then
      T=$(mktemp -d)
      mkdir -p "$T/parts" "$T/lists/partial"
      echo "deb [trusted=yes] file:$B/pkgs ./" > "$T/parts/bundle.list"
      set -- -o Dir::Etc::SourceList=/dev/null -o "Dir::Etc::SourceParts=$T/parts" \
             -o "Dir::State::Lists=$T/lists" -o APT::Sandbox::User=root
      DEBIAN_FRONTEND=noninteractive apt-get "$@" update -q \
        && DEBIAN_FRONTEND=noninteractive apt-get "$@" install -y -q --no-install-recommends python3
      rm -rf "$T"
    elif command -v dnf >/dev/null 2>&1; then
      T=$(mktemp -d)
      printf '[onionlab-bundle]\nname=onionlab bundle\nbaseurl=file://%s/pkgs\ngpgcheck=0\n' "$B" \
        > "$T/bundle.repo"
      dnf -y -q --setopt=reposdir="$T" install python3
      rm -rf "$T"
    else
      die "the offline bundle does not match this system's package manager"
    fi
    return
  fi
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -q
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends python3
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q python3 || true
    find_python >/dev/null || dnf install -y -q python3.11 || dnf install -y -q python39
  elif command -v zypper >/dev/null 2>&1; then
    zypper --non-interactive install python3 || true
    find_python >/dev/null || zypper --non-interactive install python311
  elif command -v pacman >/dev/null 2>&1; then
    pacman -Syu --noconfirm --needed python
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-progress python3
  else
    die "no supported package manager found (apt, dnf, zypper, pacman, apk)"
  fi
}

PY=$(find_python) || { install_python; PY=$(find_python) || die "Python >= 3.9 is required"; }

exec "$PY" -I -B "$REPO/admin/onionlab" install --repo "$REPO" "$@"
