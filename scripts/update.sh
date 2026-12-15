#!/usr/bin/env bash
#
# onionlab update — bring tor and the diagnostics app up to date, then verify.
#
# Usage: sudo ./scripts/update.sh [-q|--quiet]

set -euo pipefail

QUIET=0
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG_FILE="/var/log/onionlab-install.log"

for arg in "$@"; do
  case "$arg" in
    -q|--quiet) QUIET=1 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" "$*" >> "$LOG_FILE" 2>/dev/null || true
        (( QUIET )) || printf '[onionlab] %s\n' "$*"; }

(( EUID == 0 )) || { echo "must run as root (sudo $0)" >&2; exit 1; }

[[ -r /etc/os-release ]] && . /etc/os-release
ID=${ID:-unknown}

case "$ID" in
  ubuntu|debian) DEBIAN_FRONTEND=noninteractive apt-get update -qq
                 DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade tor deb.torproject.org-keyring 2>/dev/null \
                   || DEBIAN_FRONTEND=noninteractive apt-get install -y tor ;;
  fedora|rhel|centos|rocky|almalinux) dnf upgrade -y -q tor ;;
  arch|manjaro|endeavouros|cachyos) pacman -Sy --noconfirm tor ;;
  opensuse*|sles) zypper --non-interactive update tor ;;
  alpine) apk update -q && apk upgrade tor ;;
  *) echo "unsupported distro: $ID" >&2; exit 1 ;;
esac
log "tor upgraded via package manager"

# Refresh the app copy in case the repo moved forward since install.
if [[ -f "$REPO_ROOT/service/hs-app.py" ]]; then
  install -m 0755 "$REPO_ROOT/service/hs-app.py" /usr/local/lib/onionlab/hs-app.py
  log "app code refreshed from ${REPO_ROOT}"
fi

if [[ -d /run/systemd/system ]]; then
  systemctl restart tor onionlab
else
  rc-service tor restart && rc-service onionlab restart
fi
log "services restarted"

"$REPO_ROOT/scripts/doctor.sh"
