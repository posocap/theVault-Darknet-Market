#!/usr/bin/env bash
#
# onionlab uninstall — remove the hidden service experiment.
#
# By default the onion identity (private key) is kept in /var/lib/tor/onionlab
# so the same address can be re-created later. Use --purge to destroy it.
#
# Usage: sudo ./uninstall.sh [--purge] [--remove-tor] [-q|--quiet]

set -euo pipefail

PURGE=0
REMOVE_TOR=0
QUIET=0
TORRC_DIR="/etc/tor"
TOR_HS_DIR="/var/lib/tor/onionlab"
APP_DIR="/usr/local/lib/onionlab"
ETC_DIR="/etc/onionlab"

log() { (( QUIET )) || printf '[onionlab] %s\n' "$*"; }

for arg in "$@"; do
  case "$arg" in
    --purge) PURGE=1 ;;
    --remove-tor) REMOVE_TOR=1 ;;
    -q|--quiet) QUIET=1 ;;
    -h|--help)
      sed -n '2,9p' "$0"; exit 0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

(( EUID == 0 )) || { echo "must run as root (sudo $0)" >&2; exit 1; }

if [[ -s "$TOR_HS_DIR/hostname" ]]; then
  log "onion address was: $(<"$TOR_HS_DIR/hostname")"
fi

# stop services
if [[ -d /run/systemd/system ]]; then
  systemctl disable --now onionlab-watchdog.timer 2>/dev/null || true
  systemctl disable --now onionlab.service 2>/dev/null || true
  systemctl daemon-reload || true
else
  rc-service onionlab stop 2>/dev/null || true
  rc-update del onionlab default 2>/dev/null || true
fi

# tor config: remove fragment + %include
rm -f "$TORRC_DIR/onionlab.torrc" "$TORRC_DIR/torrc.d/onionlab.conf"
if [[ -f "$TORRC_DIR/torrc" ]]; then
  sed -i '/^%include .*onionlab\.torrc/d' "$TORRC_DIR/torrc"
fi
if [[ -d /run/systemd/system ]]; then
  systemctl restart tor 2>/dev/null || true
else
  rc-service tor restart 2>/dev/null || true
fi

# app + units + user
rm -rf "$APP_DIR" "$ETC_DIR"
rm -f /etc/systemd/system/onionlab.service /etc/init.d/onionlab /var/log/onionlab-app.log \
      /etc/systemd/system/onionlab-watchdog.service /etc/systemd/system/onionlab-watchdog.timer
if getent passwd onionlab >/dev/null; then
  userdel onionlab 2>/dev/null || true
fi
log "app, unit and user removed"

# identity
if (( PURGE )); then
  rm -rf "$TOR_HS_DIR"
  log "onion identity (private key) destroyed"
else
  log "onion identity kept at ${TOR_HS_DIR} (use --purge to destroy)"
fi

# optional: remove the tor package itself
if (( REMOVE_TOR )); then
  . /etc/os-release
  case "$ID" in
    ubuntu|debian) apt-get remove -y tor deb.torproject.org-keyring 2>/dev/null || apt-get remove -y tor ;;
    fedora|rhel|centos|rocky|almalinux) dnf remove -y tor ;;
    arch|manjaro|endeavouros|cachyos) pacman -R --noconfirm tor ;;
    opensuse*|sles) zypper --non-interactive remove tor ;;
    alpine) apk del tor ;;
  esac
  log "tor package removed"
fi

log "uninstall complete"
