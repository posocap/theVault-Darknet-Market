#!/usr/bin/env bash
#
# onionlab watchdog — periodic self-healing, run by onionlab-watchdog.timer.
#
# Re-asserts the file permissions tor resets on restart, checks the whole
# path (tor active, app active, /healthz reachable over the onion), and if
# anything is broken: restarts once, waits, and reports. Exits non-zero if
# still unhealthy so systemd/journal reflect the state.

set -u

HS_DIR="${ONIONLAB_HS_DIR:-/var/lib/tor/onionlab}"
SOCKS_PORT="${ONIONLAB_SOCKS_PORT:-9050}"

say() { printf 'onionlab-watchdog: %s\n' "$*" >&2; }

# tor rewrites the HS dir, hostname and cookie on every restart, which can
# drop the access the app user needs (on distros without a shared tor
# group). Idempotent; cheap to run every cycle.
ensure_readable() {
  sudo -u onionlab test -r "$HS_DIR/hostname" 2>/dev/null && return 0
  if command -v setfacl >/dev/null 2>&1; then
    setfacl -m u:onionlab:rX /var/lib/tor 2>/dev/null || true
    setfacl -m u:onionlab:rX "$HS_DIR" 2>/dev/null || true
    setfacl -m u:onionlab:r "$HS_DIR/hostname" /var/lib/tor/control.authcookie 2>/dev/null || true
  else
    chgrp onionlab /var/lib/tor "$HS_DIR" "$HS_DIR/hostname" /var/lib/tor/control.authcookie 2>/dev/null || true
    chmod g+rx /var/lib/tor "$HS_DIR" 2>/dev/null || true
    chmod g+r "$HS_DIR/hostname" /var/lib/tor/control.authcookie 2>/dev/null || true
  fi
  if ! sudo -u onionlab test -r "$HS_DIR/hostname" 2>/dev/null \
      && [[ -s "$HS_DIR/hostname" ]] && [[ -d /etc/onionlab ]]; then
    install -m 0644 "$HS_DIR/hostname" /etc/onionlab/onion.address 2>/dev/null || true
  fi
}

bootstrap_done() {
  python3 - <<'PY' 2>/dev/null
import socket
try:
    cookie = None
    for path in ("/var/lib/tor/control.authcookie", "/run/tor/control.authcookie"):
        try:
            with open(path, "rb") as fh:
                cookie = fh.read().hex()
            break
        except OSError:
            pass
    if cookie is None:
        raise SystemExit(1)
    with socket.create_connection(("127.0.0.1", 9051), timeout=5) as s:
        f = s.makefile("rwb")
        f.write(("AUTHENTICATE %s\r\n" % cookie).encode()); f.flush()
        if not f.readline().startswith(b"250"):
            raise SystemExit(1)
        f.write(b"GETINFO status/bootstrap-phase\r\n"); f.flush()
        done = False
        while True:
            line = f.readline().decode(errors="replace")
            if "PROGRESS=100" in line:
                done = True
            if line.startswith("250 "):
                break
        raise SystemExit(0 if done else 1)
except SystemExit:
    raise
except Exception:
    raise SystemExit(1)
PY
}

healthy() {
  systemctl is-active --quiet tor || return 1
  systemctl is-active --quiet onionlab || return 1
  [[ -s "$HS_DIR/hostname" ]] || return 1
  local onion
  onion="$(cat "$HS_DIR/hostname")"
  curl --silent --fail --max-time 60 --socks5-hostname "127.0.0.1:${SOCKS_PORT}" \
    "http://${onion}/healthz" >/dev/null 2>&1
}

[[ -d /run/systemd/system ]] || exit 0
# Do nothing until the installer finished completely — restarting tor
# mid-install (e.g. while it is still bootstrapping) only causes churn.
[[ -f /etc/onionlab/installed ]] || exit 0
ensure_readable

if healthy; then
  exit 0
fi

# tor active but still bootstrapping is normal after a restart: give it
# time instead of restarting it into another slow bootstrap.
if systemctl is-active --quiet tor && ! bootstrap_done; then
  say "tor active but not fully bootstrapped yet; waiting for next cycle"
  exit 0
fi

say "unhealthy: restarting tor and onionlab"
systemctl restart tor onionlab
ensure_readable

local_wait() {
  local i
  for i in $(seq 1 24); do
    if healthy; then return 0; fi
    sleep 5
  done
  return 1
}

if local_wait; then
  say "recovered after restart"
  exit 0
fi

say "still unhealthy after restart — manual attention required (journalctl -u tor -u onionlab)"
exit 1
