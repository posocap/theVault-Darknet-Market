#!/usr/bin/env bash
#
# onionlab installer — fully automated, cross-distro Tor v3 hidden service lab.
#
# Installs tor (from the official Tor Project repository where possible),
# configures a v3 onion service fronted by a diagnostics web app, and
# verifies the whole path end-to-end through tor itself.
#
# Usage: sudo ./install.sh [-q|--quiet] [-y|--yes] [--ssh] [--port N]
#                          [--no-tor-repo] [-h|--help]

set -Eeuo pipefail

readonly ONIONLAB_VERSION="0.1.0"
readonly LOG_FILE="/var/log/onionlab-install.log"
readonly APP_DIR="/usr/local/lib/onionlab"
readonly ETC_DIR="/etc/onionlab"
readonly TORRC_DIR="/etc/tor"
readonly TOR_HS_DIR="/var/lib/tor/onionlab"
readonly REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

APP_PORT=8085
SOCKS_PORT=9050
CONTROL_PORT=9051
QUIET=0
ASSUME_YES=0
ENABLE_SSH=0
NO_TOR_REPO=0
WANT_TOKEN=0
CLIENT_AUTH_KEYS=()
TOR_GROUP=""
HS_FRAGMENT=""

# ---------------------------------------------------------------- logging ---

log() {
  local ts
  ts="$(date '+%Y-%m-%dT%H:%M:%S%z')"
  printf '[%s] %s\n' "$ts" "$*" >> "$LOG_FILE" 2>/dev/null || true
  (( QUIET )) || printf '[onionlab] %s\n' "$*"
}

die() {
  printf '[onionlab] ERROR: %s\n' "$*" >&2
  printf '[%s] ERROR: %s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" "$*" >> "$LOG_FILE" 2>/dev/null || true
  exit 1
}

on_err() {
  local ec=$? line=${1:-?}
  log "ERROR: installer failed at line ${line} (exit ${ec})"
  if [[ -d /run/systemd/system ]]; then
    local torlog
    torlog="$(journalctl -u tor -n 15 --no-pager 2>/dev/null | tail -n 15 || true)"
    if [[ -n "$torlog" ]]; then
      log "last tor journal lines:"
      while IFS= read -r l; do log "  ${l}"; done <<< "$torlog"
    fi
  fi
  log "full installer log: ${LOG_FILE}"
}
trap 'on_err $LINENO' ERR

retry() {
  local n=$1 attempt
  shift
  for ((attempt = 1; attempt <= n; attempt++)); do
    if "$@"; then return 0; fi
    log "command failed (attempt ${attempt}/${n}): $*"
    sleep $((attempt * 2))
  done
  return 1
}

confirm() {
  (( ASSUME_YES )) && return 0
  local reply
  read -r -p "$1 [y/N] " reply
  [[ ${reply,,} == y* ]]
}

# ------------------------------------------------------------------ args ----

usage() {
  cat <<EOF
onionlab installer v${ONIONLAB_VERSION}

Usage:
  sudo $0 [options]

Options:
  -q, --quiet     unattended progress: only the final onion URL is printed
  -y, --yes       assume yes for the single confirmation prompt
  --ssh           also expose local SSH (127.0.0.1:22) over the onion service
  --port N        local app port (default ${APP_PORT})
  --token         require a random bearer token on /diag and /selftest
  --client-auth KEY  restrict the onion service to holders of the matching
                  x25519 client-auth private key (KEY = base32 public key or
                  a full "descriptor:x25519:..." line). Repeatable.
  --no-tor-repo   skip the Tor Project repository; use the distro tor package
  -h, --help      this help
EOF
}

parse_args() {
  while (($#)); do
    case "$1" in
      -q|--quiet) QUIET=1 ;;
      -y|--yes) ASSUME_YES=1 ;;
      --ssh) ENABLE_SSH=1 ;;
      --port) [[ ${2:-} =~ ^[0-9]+$ ]] || die "--port requires a number"; APP_PORT=$2; shift ;;
      --token) WANT_TOKEN=1 ;;
      --client-auth)
        [[ -n ${2:-} ]] || die "--client-auth requires a key argument"
        CLIENT_AUTH_KEYS+=("$2")
        shift
        ;;
      --no-tor-repo) NO_TOR_REPO=1 ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown option: $1 (see --help)" ;;
    esac
    shift
  done
  # Non-interactive shells (CI, pipes) cannot answer prompts.
  [[ -t 0 ]] || ASSUME_YES=1
}

# ------------------------------------------------------------- detection ----

DISTRO="unknown"
FAMILY=""

detect_distro() {
  [[ -r /etc/os-release ]] || die "cannot detect distribution: /etc/os-release missing"
  # shellcheck disable=SC1091
  . /etc/os-release
  DISTRO=${ID:-unknown}
  case "$DISTRO" in
    ubuntu|debian) FAMILY=deb ;;
    fedora|rhel|centos|rocky|almalinux|amzn|ol|nobara) FAMILY=rpm ;;
    arch|manjaro|endeavouros|cachyos) FAMILY=pac ;;
    opensuse*|sles) FAMILY=suse ;;
    alpine) FAMILY=apk ;;
    *) die "unsupported distribution '${DISTRO}' (supported: debian/ubuntu, fedora/rhel, arch, opensuse, alpine)" ;;
  esac
  log "detected distribution: ${PRETTY_NAME:-${DISTRO}}"
}

is_systemd() { [[ -d /run/systemd/system ]]; }

# ------------------------------------------------------------- packaging ----

pkg_refresh() {
  case "$FAMILY" in
    deb)  DEBIAN_FRONTEND=noninteractive apt-get update -qq ;;
    rpm)  dnf -q makecache --refresh ;;
    pac)  pacman -Sy --noconfirm ;;
    suse) zypper --non-interactive --quiet refresh ;;
    apk)  apk update -q ;;
  esac
}

pkg_install() {
  case "$FAMILY" in
    deb)  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@" ;;
    rpm)  dnf install -y -q "$@" ;;
    pac)  pacman -S --noconfirm --needed "$@" ;;
    suse) zypper --non-interactive install "$@" ;;
    apk)  apk add --no-progress "$@" ;;
  esac
}

# Official Tor Project repository: keeps tor current on deb-family systems,
# where distro packages are often months behind.
setup_tor_repo_deb() {
  pkg_refresh
  pkg_install ca-certificates curl gnupg
  local keyring="/usr/share/keyrings/torproject-archive-keyring.gpg"
  if retry 3 curl -fsSL https://deb.torproject.org/torproject.org/A3C4F0F979CAA22CDBA8F512EE8CBC9E886DDD89.asc \
      | gpg --dearmor --yes -o "$keyring"; then
    {
      echo "deb [signed-by=${keyring}] https://deb.torproject.org/torproject.org ${VERSION_CODENAME:-stable} main"
      echo "deb-src [signed-by=${keyring}] https://deb.torproject.org/torproject.org ${VERSION_CODENAME:-stable} main"
    } > /etc/apt/sources.list.d/torproject.list
    pkg_refresh
    pkg_install tor deb.torproject.org-keyring || log "WARN: tor install from Tor repo failed; falling back to distro package"
  else
    log "WARN: could not fetch the Tor Project signing key; using the distro tor package"
  fi
}

install_tor() {
  log "installing tor + python3 (this may take a minute)"
  case "$FAMILY" in
    deb)
      if (( NO_TOR_REPO )); then pkg_refresh; else setup_tor_repo_deb; fi
      pkg_install tor python3 curl
      ;;
    rpm)  retry 2 pkg_refresh || log "WARN: metadata refresh failed; trying install anyway"
          pkg_install tor python3 curl ;;
    pac)  pkg_refresh
          pkg_install tor python3 curl ;;
    suse) retry 2 pkg_refresh || true
          pkg_install tor python3 curl ;;
    apk)  retry 2 pkg_install tor python3 curl || { pkg_refresh; pkg_install tor python3 curl; } ;;
  esac
  command -v tor >/dev/null 2>&1 || die "tor was not found after installation — check package manager output"
  log "tor $(tor --version 2>/dev/null | head -n1 | awk '{print $3}') installed"
}

create_app_user() {
  if ! getent passwd onionlab >/dev/null; then
    if command -v useradd >/dev/null 2>&1; then
      useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin onionlab \
        || useradd --system --no-create-home --home-dir /nonexistent --shell /sbin/nologin onionlab \
        || die "could not create system user 'onionlab'"
    else
      adduser -S -D -H -h /nonexistent -s /sbin/nologin onionlab \
        || die "could not create system user 'onionlab'"
    fi
  fi
  log "app user 'onionlab' ready"
}

# The app must read tor's cookie and hostname files. Best case: the tor
# daemon runs under a dedicated group (debian-tor / tor) and we join it.
# Some distros ship no such group (or run tor as root), so the caller
# falls back to ensure_hs_readable().
detect_tor_group() {
  TOR_GROUP="$(stat -c '%G' /var/lib/tor 2>/dev/null || true)"
  if [[ -z "$TOR_GROUP" || "$TOR_GROUP" == "root" ]] || ! getent group "$TOR_GROUP" >/dev/null; then
    # e.g. data dir pre-created with group root: fall back to the group the
    # daemon actually stamps on its files (cookie, HS dir).
    TOR_GROUP="$(stat -c '%G' /var/lib/tor/control.authcookie 2>/dev/null || true)"
  fi
  if [[ -z "$TOR_GROUP" || "$TOR_GROUP" == "root" ]] || ! getent group "$TOR_GROUP" >/dev/null; then
    TOR_GROUP=""
  fi
  if [[ -n "$TOR_GROUP" ]]; then
    log "tor data group detected: ${TOR_GROUP} (app will join it)"
  else
    log "no shared tor group usable; will ensure file readability directly"
  fi
}

# Fallback for distros where the app user cannot traverse tor's data dir:
# grant the app user access via ACL if available, else via group/perm change.
# Re-applied by the watchdog because tor rewrites these files on restart.
ensure_hs_readable() {
  if sudo -u onionlab test -r "$TOR_HS_DIR/hostname" 2>/dev/null; then
    return 0
  fi
  log "app user cannot read tor HS files yet — applying fallback permissions"
  if command -v setfacl >/dev/null 2>&1; then
    setfacl -m u:onionlab:rX /var/lib/tor 2>/dev/null || true
    setfacl -m u:onionlab:rX "$TOR_HS_DIR" 2>/dev/null || true
    setfacl -m u:onionlab:r "$TOR_HS_DIR/hostname" /var/lib/tor/control.authcookie 2>/dev/null || true
  else
    chgrp onionlab /var/lib/tor "$TOR_HS_DIR" "$TOR_HS_DIR/hostname" /var/lib/tor/control.authcookie 2>/dev/null || true
    chmod g+rx /var/lib/tor "$TOR_HS_DIR" 2>/dev/null || true
    chmod g+r "$TOR_HS_DIR/hostname" /var/lib/tor/control.authcookie 2>/dev/null || true
  fi
  # Last-resort copy so the app always has an address to serve in /diag.
  if ! sudo -u onionlab test -r "$TOR_HS_DIR/hostname" 2>/dev/null; then
    install -m 0644 "$TOR_HS_DIR/hostname" "$ETC_DIR/onion.address" 2>/dev/null || true
    log "copied onion address to ${ETC_DIR}/onion.address as a readable fallback"
  fi
  sudo -u onionlab test -r "$TOR_HS_DIR/hostname" 2>/dev/null \
    || log "WARN: onion address still unreadable by app user — /diag will lack the address"
}

# -------------------------------------------------------------- config ------

write_torrc() {
  install -d -m 0755 "$TORRC_DIR"
  local ssh_block=""
  if (( ENABLE_SSH )); then
    ssh_block=$'\nHiddenServicePort 22 127.0.0.1:22'
  fi
  local fragment_body
  fragment_body="$(cat <<EOF
# Managed by onionlab v${ONIONLAB_VERSION}. Remove this file (and any %include
# pointing at it) to uninstall the experiment.
SocksPort 127.0.0.1:${SOCKS_PORT}
ControlPort 127.0.0.1:${CONTROL_PORT}
CookieAuthentication 1
CookieAuthFile /var/lib/tor/control.authcookie
CookieAuthFileGroupReadable 1
DataDirectoryGroupReadable 1
HiddenServiceDir ${TOR_HS_DIR}/
HiddenServiceDirGroupReadable 1
HiddenServicePort 80 127.0.0.1:${APP_PORT}
HiddenServiceVersion 3
HiddenServiceEnableIntroDoSDefense 1${ssh_block}
EOF
)"
  # Prefer the distro's existing drop-in include (e.g. Fedora's
  # /etc/tor/torrc.d/*.conf); fall back to our own %include line.
  if [[ -d "$TORRC_DIR/torrc.d" ]] && grep -qs '^%include .*torrc\.d' "$TORRC_DIR/torrc"; then
    HS_FRAGMENT="$TORRC_DIR/torrc.d/onionlab.conf"
    printf '%s\n' "$fragment_body" > "$HS_FRAGMENT"
    log "tor config written as drop-in ${HS_FRAGMENT}"
  else
    HS_FRAGMENT="$TORRC_DIR/onionlab.torrc"
    printf '%s\n' "$fragment_body" > "$HS_FRAGMENT"
    local main="$TORRC_DIR/torrc"
    if [[ ! -f "$main" && -f "$TORRC_DIR/torrc.dist" ]]; then
      main="$TORRC_DIR/torrc.dist"
    fi
    [[ -f "$main" ]] || : > "$main"
    if ! grep -q '^%include .*onionlab\.torrc' "$main"; then
      printf '\n%%include %s/onionlab.torrc\n' "$TORRC_DIR" >> "$main"
    fi
    log "tor config written (${HS_FRAGMENT}, included from ${main})"
  fi
  chmod 0644 "$HS_FRAGMENT"
  if (( ENABLE_SSH )); then
    log "SSH exposure enabled: sshd must be listening on 127.0.0.1:22"
  fi
  if ((${#CLIENT_AUTH_KEYS[@]})); then
    log "client authorization will be enabled for ${#CLIENT_AUTH_KEYS[@]} key(s)"
  fi
}

install_app() {
  install -d -m 0755 "$APP_DIR" "$ETC_DIR"
  install -m 0755 "$REPO_ROOT/service/hs-app.py" "$APP_DIR/hs-app.py"
  local env_file="$ETC_DIR/onionlab.env"
  {
    echo "ONIONLAB_PORT=${APP_PORT}"
    echo "ONIONLAB_SOCKS_PORT=${SOCKS_PORT}"
    echo "ONIONLAB_CONTROL_PORT=${CONTROL_PORT}"
    echo "ONIONLAB_HS_DIR=${TOR_HS_DIR}"
  } > "$env_file"
  if (( WANT_TOKEN )); then
    local token
    token="$(openssl rand -hex 16 2>/dev/null || od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
    [[ -n "$token" ]] || die "could not generate a random token"
    echo "ONIONLAB_TOKEN=${token}" >> "$env_file"
    # systemd (PID 1, root) reads EnvironmentFile; the app never needs to
    # read this file itself, so keep it root-only.
    chmod 0640 "$env_file"
    printf 'ONIONLAB_TOKEN=%s\n' "$token" >> "$LOG_FILE"
  else
    chmod 0644 "$env_file"
  fi
  log "diagnostics app installed to ${APP_DIR}"
}

install_units() {
  if is_systemd; then
    install -m 0644 "$REPO_ROOT/service/onionlab.service" /etc/systemd/system/onionlab.service
    if [[ -n "$TOR_GROUP" ]]; then
      sed -i "s/__TOR_GROUP__/${TOR_GROUP}/" /etc/systemd/system/onionlab.service
    else
      # A SupplementaryGroups entry for a nonexistent group would stop the
      # unit from starting at all — remove it instead.
      sed -i '/^SupplementaryGroups=__TOR_GROUP__$/d' /etc/systemd/system/onionlab.service
    fi
    install -m 0644 "$REPO_ROOT/service/onionlab-watchdog.service" /etc/systemd/system/
    install -m 0644 "$REPO_ROOT/service/onionlab-watchdog.timer" /etc/systemd/system/
    install -m 0755 "$REPO_ROOT/scripts/watchdog.sh" "$APP_DIR/watchdog.sh"
    systemctl daemon-reload
    systemctl enable onionlab.service >/dev/null 2>&1
    systemctl enable --now onionlab-watchdog.timer >/dev/null 2>&1
    log "systemd units installed (app enabled, watchdog timer active)"
  else
    install -m 0755 "$REPO_ROOT/service/onionlab.openrc" /etc/init.d/onionlab
    rc-update add onionlab default >/dev/null 2>&1 || true
    log "OpenRC service installed and added to default runlevel (no watchdog on OpenRC)"
  fi
}

# Client authorization ("restricted discovery"): the onion descriptor is
# only decryptable by holders of the paired x25519 private key. Files go
# into <HSdir>/authorized_clients/, which tor must have created first —
# so this runs after start_tor and restarts tor once.
write_client_auth() {
  ((${#CLIENT_AUTH_KEYS[@]})) || return 0
  local dir="$TOR_HS_DIR/authorized_clients"
  [[ -d "$TOR_HS_DIR" ]] || die "hidden service dir missing; cannot install client auth"
  install -d -m 0700 "$dir"
  local i=0 key
  for key in "${CLIENT_AUTH_KEYS[@]}"; do
    key="${key#descriptor:x25519:}"
    [[ "$key" =~ ^[A-Z2-7]{52}$ ]] || die "client-auth key looks invalid (want 52-char base32 or a descriptor:x25519: line): $key"
    printf 'descriptor:x25519:%s\n' "$key" > "$dir/client$((++i)).auth"
  done
  chmod 0600 "$dir"/*.auth
  log "client auth installed for ${i} key(s); restarting tor"
  if is_systemd; then systemctl restart tor; else rc-service tor restart; fi
  start_tor_wait
}

wait_bootstrap() {
  log "waiting for tor bootstrap to reach 100% (up to 120s)"
  local waited=0 phase
  while ((waited < 120)); do
    phase="$(python3 - "/var/lib/tor/control.authcookie" "$CONTROL_PORT" <<'PY'
import socket, sys
cookie_path, port = sys.argv[1], int(sys.argv[2])
try:
    with open(cookie_path, "rb") as fh:
        cookie = fh.read().hex()
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        f = s.makefile("rwb")
        f.write(("AUTHENTICATE %s\r\n" % cookie).encode()); f.flush()
        if not f.readline().startswith(b"250"):
            print("auth-failed"); raise SystemExit(0)
        f.write(b"GETINFO status/bootstrap-phase\r\n"); f.flush()
        while True:
            line = f.readline().decode(errors="replace")
            if "bootstrap-phase" in line:
                print(line.strip().split("=", 1)[-1])
            if line.startswith("250 "):
                break
except Exception as exc:
    print("error: %s" % exc)
PY
)"
    case "$phase" in
      *"PROGRESS=100"*) log "tor bootstrapped"; return 0 ;;
      error*|auth-failed) log "control port not usable yet (${phase})" ;;
      *) log "bootstrap: ${phase:-unknown}" ;;
    esac
    if is_systemd && ! systemctl is-active --quiet tor; then
      journalctl -u tor -n 20 --no-pager >&2 2>/dev/null || true
      die "tor service died during bootstrap"
    fi
    sleep 5
    waited=$((waited + 5))
  done
  die "tor did not finish bootstrapping within 120s (check: journalctl -u tor)"
}

# --------------------------------------------------------------- startup ----

# Some distros (Fedora) ship tor without pre-creating /var/lib/tor; tor then
# dies writing its cookie/HS files. Create it with the right owner before
# first start. The daemon user is taken from the User directive tor itself
# uses (defaults-torrc), then the systemd unit, then well-known names.
prepare_data_dir() {
  [[ -d /var/lib/tor ]] && return 0
  local owner=""
  owner="$(grep -hs '^User' /usr/share/tor/defaults-torrc "$TORRC_DIR/torrc" 2>/dev/null \
            | awk '{print $2}' | tail -1 || true)"
  if [[ -z "$owner" ]] && is_systemd; then
    owner="$(systemctl show tor -p User --value 2>/dev/null || true)"
  fi
  if [[ -z "$owner" ]] || ! getent passwd "$owner" >/dev/null; then
    if getent passwd tor >/dev/null; then owner="tor"
    elif getent passwd toranon >/dev/null; then owner="toranon"
    else owner="root"; fi
  fi
  install -d -m 0700 -o "$owner" -g "$(id -gn "$owner")" /var/lib/tor
  log "created tor data dir /var/lib/tor (owner: ${owner})"
}

start_tor() {
  prepare_data_dir
  log "starting tor and waiting for onion address (up to 180s)"
  if is_systemd; then
    systemctl enable tor >/dev/null 2>&1 || true
    systemctl restart tor
  else
    rc-service tor restart || rc-service tor start
  fi
  start_tor_wait
}

start_tor_wait() {
  local waited=0
  while ((waited < 180)); do
    if [[ -s "$TOR_HS_DIR/hostname" ]]; then
      log "onion service registered"
      return 0
    fi
    if is_systemd && ! systemctl is-active --quiet tor; then
      journalctl -u tor -n 20 --no-pager >&2 2>/dev/null || true
      die "tor service is not running — see journal lines above (often a torrc port conflict)"
    fi
    sleep 5
    waited=$((waited + 5))
  done
  die "tor did not publish an onion address within 180s (check: journalctl -u tor)"
}

start_app() {
  if is_systemd; then
    systemctl restart onionlab
    retry 10 systemctl is-active --quiet onionlab \
      || die "onionlab service failed to start — inspect: journalctl -u onionlab -n 50"
  else
    rc-service onionlab restart || rc-service onionlab start
    sleep 2
  fi
  log "diagnostics app listening on 127.0.0.1:${APP_PORT}"
}

# ------------------------------------------------------------ self-test -----

selftest() {
  local onion
  onion="$(<"$TOR_HS_DIR/hostname")"
  log "self-test: requesting /healthz through tor (this exercises the full onion path)"
  if retry 6 curl --silent --show-error --fail --max-time 90 \
      --socks5-hostname "127.0.0.1:${SOCKS_PORT}" "http://${onion}/healthz" >/dev/null; then
    log "self-test passed: hidden service is reachable over tor"
  else
    die "self-test failed: http://${onion}/healthz unreachable through tor (try scripts/doctor.sh)"
  fi
}

print_summary() {
  local onion
  onion="$(<"$TOR_HS_DIR/hostname")"
  if (( QUIET )); then
    printf 'http://%s\n' "$onion"
    return
  fi
  cat <<EOF

onionlab v${ONIONLAB_VERSION} installed successfully.

  onion address  : http://${onion}
  dashboard      : http://${onion}/            (tor browser)
  json diagnostics: http://${onion}/diag       (curl --socks5-hostname 127.0.0.1:${SOCKS_PORT} ...)
  health probe   : http://${onion}/healthz
  round-trip test: http://${onion}/selftest
EOF
  if (( WANT_TOKEN )); then
    cat <<EOF
  api token      : (grep ONIONLAB_TOKEN ${ETC_DIR}/onionlab.env — required on /diag and /selftest)
EOF
  fi
  if ((${#CLIENT_AUTH_KEYS[@]})); then
    cat <<EOF
  client auth    : ENABLED — the descriptor is only reachable by authorized
                   clients (see ${TOR_HS_DIR}/authorized_clients/); clients
                   need the matching .auth_private key in ClientOnionAuthDir
EOF
  fi
  if (( ENABLE_SSH )); then
    cat <<EOF
  ssh over tor   : ssh -o ProxyCommand='nc -x 127.0.0.1:${SOCKS_PORT} %h %p' root@${onion}
EOF
  fi
  cat <<EOF

  local socks    : 127.0.0.1:${SOCKS_PORT}
  diagnostics    : ${REPO_ROOT}/scripts/doctor.sh
  update         : ${REPO_ROOT}/scripts/update.sh
  uninstall      : ${REPO_ROOT}/uninstall.sh [--purge]

Note: .onion addresses resolve only through tor (tor browser or a local
socks proxy on 127.0.0.1:${SOCKS_PORT}). Installer log: ${LOG_FILE}
EOF
}

# ----------------------------------------------------------------- main -----

main() {
  parse_args "$@"
  : > "$LOG_FILE" 2>/dev/null || LOG_FILE="/tmp/onionlab-install.log"
  chmod 0600 "$LOG_FILE" 2>/dev/null || true
  log "onionlab installer v${ONIONLAB_VERSION} starting"
  (( EUID == 0 )) || die "must run as root (try: sudo $0)"
  is_systemd || log "systemd not detected — will use OpenRC"
  confirm "Install the onionlab hidden service on this machine?" || { log "aborted by user"; exit 0; }

  detect_distro
  install_tor
  create_app_user
  write_torrc
  install_app
  start_tor            # tor creates /var/lib/tor and the HS dir here
  detect_tor_group
  install_units
  ensure_hs_readable
  write_client_auth
  wait_bootstrap
  start_app
  selftest
  # Watchdog gate: only start self-healing once a full install succeeded.
  : > "$ETC_DIR/installed"
  print_summary
}

main "$@"
