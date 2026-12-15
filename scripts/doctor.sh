#!/usr/bin/env bash
#
# onionlab doctor — layered diagnostics for the hidden service experiment.
# Exit code 0 = healthy, 1 = at least one check failed.
#
# Usage: ./scripts/doctor.sh [-q|--quiet]

set -u

SOCKS_PORT="${ONIONLAB_SOCKS_PORT:-9050}"
CONTROL_PORT="${ONIONLAB_CONTROL_PORT:-9051}"
HS_DIR="${ONIONLAB_HS_DIR:-/var/lib/tor/onionlab}"
QUIET=0

for arg in "$@"; do
  case "$arg" in
    -q|--quiet) QUIET=1 ;;
    -h|--help) echo "usage: $0 [-q|--quiet]"; exit 0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

PASS=0; FAIL=0; WARN=0
ok()   { PASS=$((PASS+1)); (( QUIET )) || printf '  [ ok ] %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf '  [FAIL] %s\n' "$1"; }
warn() { WARN=$((WARN+1)); printf '  [WARN] %s\n' "$1"; }

echo "onionlab doctor"

# 1. tor daemon
if [[ -d /run/systemd/system ]]; then
  if systemctl is-active --quiet tor; then ok "tor service is active"
  else bad "tor service is not active — try: systemctl status tor; journalctl -u tor -n 50"; fi
else
  if rc-service tor status >/dev/null 2>&1; then ok "tor service is active"
  else bad "tor service is not active — try: rc-service tor status"; fi
fi

# 2. version currency (informational)
if command -v tor >/dev/null 2>&1; then
  ver="$(tor --version 2>/dev/null | head -1 | awk '{print $3}')"
  if [[ -z "$ver" ]]; then
    warn "could not determine tor version"
  elif [[ "$(printf '%s\n%s\n' "$ver" "0.4.5" | sort -V | head -1)" == "$ver" ]]; then
    warn "tor ${ver} is older than 0.4.5 — update via scripts/update.sh"
  else
    ok "tor version ${ver}"
  fi
else
  bad "tor binary not found"
fi

# 3. SocksPort reachable
if timeout 3 bash -c "</dev/tcp/127.0.0.1/${SOCKS_PORT}" 2>/dev/null; then
  ok "SocksPort 127.0.0.1:${SOCKS_PORT} is listening"
else
  bad "SocksPort 127.0.0.1:${SOCKS_PORT} not reachable"
fi

# 4. control port + bootstrap phase
bootstrap="$(python3 - "$CONTROL_PORT" "/var/lib/tor/control.authcookie" <<'PY'
import socket, sys
port = int(sys.argv[1])
cookie = None
for path in (sys.argv[2], "/run/tor/control.authcookie", "/var/lib/tor/control.authcookie"):
    try:
        with open(path, "rb") as fh:
            cookie = fh.read().hex()
        break
    except OSError:
        pass
if cookie is None:
    print("cookie not found"); raise SystemExit(0)
try:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        f = s.makefile("rwb")
        f.write(("AUTHENTICATE %s\r\n" % cookie).encode()); f.flush()
        if not f.readline().startswith(b"250"):
            print("auth failed"); raise SystemExit(0)
        f.write(b"GETINFO status/bootstrap-phase\r\n"); f.flush()
        while True:
            line = f.readline().decode(errors="replace")
            if line.startswith("250 ") or line.startswith("250-"):
                if "bootstrap-phase" in line:
                    print(line.strip().split("=", 1)[-1])
                if line.startswith("250 "):
                    break
            elif line.startswith("5"):
                print("control error"); break
except Exception as exc:
    print("error: %s" % exc)
PY
)"
case "$bootstrap" in
  *"PROGRESS=100"*) ok "tor bootstrapped: ${bootstrap}" ;;
  error*|cookie*|auth*) warn "control port check: ${bootstrap}" ;;
  "") warn "control port gave no bootstrap info" ;;
  *) warn "tor not fully bootstrapped yet: ${bootstrap}" ;;
esac

# 5. onion address
if [[ -s "$HS_DIR/hostname" ]]; then
  ONION="$(<"$HS_DIR/hostname")"
  ok "onion address: ${ONION}"
else
  ONION=""
  bad "no onion address at ${HS_DIR}/hostname yet"
fi

# 5b. can the app user actually read tor's files? (root-only check)
if (( EUID == 0 )) && id onionlab >/dev/null 2>&1; then
  if sudo -u onionlab test -r "$HS_DIR/hostname" 2>/dev/null \
      || [[ -r /etc/onionlab/onion.address ]]; then
    ok "app user can read the onion address"
  else
    bad "app user cannot read ${HS_DIR}/hostname — run scripts/watchdog.sh to re-apply access"
  fi
fi

# 6. HTTP over tor
if [[ -n "$ONION" ]] && command -v curl >/dev/null 2>&1; then
  if curl --silent --show-error --fail --max-time 90 \
      --socks5-hostname "127.0.0.1:${SOCKS_PORT}" "http://${ONION}/healthz" >/dev/null 2>&1; then
    ok "GET /healthz over tor returned 200"
  else
    bad "GET /healthz over tor failed"
  fi
  if curl --silent --show-error --max-time 90 \
      --socks5-hostname "127.0.0.1:${SOCKS_PORT}" "http://${ONION}/diag" 2>/dev/null \
      | python3 -m json.tool >/dev/null 2>&1; then
    ok "GET /diag over tor returned valid JSON"
  else
    bad "GET /diag over tor failed or returned invalid JSON"
  fi

  # 7. general tor connectivity (informational — the HS itself works without this)
  if curl --silent --fail --max-time 60 \
      --socks5-hostname "127.0.0.1:${SOCKS_PORT}" "https://check.torproject.org/api/ip" \
      >/dev/null 2>&1; then
    ok "tor exit connectivity confirmed (check.torproject.org reachable)"
  else
    warn "tor exit connectivity unconfirmed (does not affect the hidden service)"
  fi
else
  [[ -n "$ONION" ]] || bad "skipping HTTP checks: no onion address"
  command -v curl >/dev/null 2>&1 || bad "curl not installed"
fi

printf '\nsummary: %d ok, %d failed, %d warnings\n' "$PASS" "$FAIL" "$WARN"
(( FAIL == 0 ))
