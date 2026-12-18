#!/bin/sh
# End-to-end test, run as root INSIDE a disposable systemd container
# (see run.sh). Exercises a real install against the live Tor network.
#
# Env: EXTRA_INSTALL_ARGS (optional)
set -eu

SRC=/src
CLIENT_DIR=/tmp/client-tor
pass() { printf '\033[32mPASS\033[0m %s\n' "$*"; }
fail() { printf '\033[31mFAIL\033[0m %s\n' "$*"; exit 1; }
step() { printf '\n==== %s\n' "$*"; }

client_tor() {   # $1 = auth dir (may be empty): a SEPARATE tor acting as visitor
  stop_client_tor
  mkdir -p "$CLIENT_DIR/data" && chmod 700 "$CLIENT_DIR/data"
  set -- --SocksPort 39050 --DataDirectory "$CLIENT_DIR/data" --RunAsDaemon 1 \
         --PidFile "$CLIENT_DIR/pid" --Log "notice file $CLIENT_DIR/log" ${1:+--ClientOnionAuthDir "$1"}
  tor --defaults-torrc /dev/null --ignore-missing-torrc -f /nonexistent "$@" >/dev/null
  i=0
  until grep -q "Bootstrapped 100%" "$CLIENT_DIR/log" 2>/dev/null; do
    i=$((i + 1)); [ $i -lt 180 ] || fail "client tor did not bootstrap"; sleep 1
  done
}
stop_client_tor() {
  [ -f "$CLIENT_DIR/pid" ] && kill "$(cat "$CLIENT_DIR/pid")" 2>/dev/null || true
  sleep 1; rm -rf "$CLIENT_DIR/pid"
}
fetch() {        # fetch $1 through the client tor; retries ($2, default 6) cover descriptor propagation
  n=0
  while [ $n -lt "${2:-6}" ]; do
    if curl -sS --max-time 90 --socks5-hostname 127.0.0.1:39050 -o /tmp/page -w '%{http_code}' "$1" \
        > /tmp/code 2>/tmp/curlerr && [ "$(cat /tmp/code)" = 200 ]; then return 0; fi
    n=$((n + 1)); sleep 10
  done
  return 1
}

step "authorized key for root (so SSH hardening can disable passwords)"
mkdir -p /root/.ssh && chmod 700 /root/.ssh
echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF8eNLcJ1Wkx3oX9WkxG2tXvYFq2v7n4lE0Yq8j3Jm1Q test@ci" \
  > /root/.ssh/authorized_keys
[ -n "${BUNDLE_PUBKEY:-}" ] && echo "$BUNDLE_PUBKEY bundle-signer" >> /root/.ssh/authorized_keys
command -v ssh-keygen >/dev/null && ssh-keygen -A >/dev/null 2>&1 || true

step "install (non-interactive, quiet)"
# shellcheck disable=SC2086
"$SRC/install.sh" -y -q ${EXTRA_INSTALL_ARGS:-} > /tmp/install.out 2>&1 || { cat /tmp/install.out; fail "install"; }
URL=$(grep -m1 '^http://' /tmp/install.out) || { cat /tmp/install.out; fail "no URL printed"; }
ADDR=${URL#http://}
pass "installed: $URL"

step "status"
onionlab status || fail "status reported failures"
pass "status clean"

step "hardening properties"
[ "$(systemctl show -p IPAddressDeny --value onionlab-app)" != "" ] || fail "app IPAddressDeny missing"
[ "$(stat -c %U /var/lib/onionlab-tor/hs)" = onionlab-tor ] || fail "hs dir owner"
[ "$(stat -c %a /var/lib/onionlab-tor/hs)" = 700 ] || fail "hs dir mode"
# The app has no TCP listener at all: only tor can reach it, via its socket.
APP_PID=$(systemctl show -p MainPID --value onionlab-app)
ss -Htlnp 2>/dev/null | grep -q "pid=$APP_PID," && fail "app has a TCP listener"
[ -S /run/onionlab-app/http.sock ] || fail "app socket missing"
[ "$(stat -c %a:%G /run/onionlab-app/http.sock)" = 660:onionlab-web ] || fail "app socket permissions"
id -nG onionlab-tor | grep -qw onionlab-web || fail "tor cannot open the app socket"
# Another local user cannot connect.
useradd -M -s /bin/sh e2e-local 2>/dev/null || adduser -D -H e2e-local 2>/dev/null || true
if su -s /bin/sh e2e-local -c "curl -s --max-time 5 --unix-socket /run/onionlab-app/http.sock http://x/" >/dev/null 2>&1; then
  fail "a local user reached the app directly"
fi
userdel e2e-local 2>/dev/null || deluser e2e-local 2>/dev/null || true
# Without tor's PROXY line the app refuses; with it, no Server header.
curl -s --max-time 5 --unix-socket /run/onionlab-app/http.sock http://x/ | grep -q . \
  && fail "app answered a request without tor's PROXY line"
curl -s --max-time 5 --haproxy-protocol -D - -o /dev/null --unix-socket /run/onionlab-app/http.sock \
  http://x/ | grep -qi '^server:' && fail "Server header leaked"
[ "$(systemctl show -p PrivateNetwork --value onionlab-app)" = yes ] || echo "  (PrivateNetwork relaxed in this container)"
nft list chain inet onionlab output 2>/dev/null | grep -q "meta skuid" || fail "no outbound rule for the app user"
nft list table inet onionlab >/dev/null 2>&1 && pass "firewall table loaded" || fail "firewall missing"
if command -v sshd >/dev/null; then
  sshd -T 2>/dev/null | grep -qi '^authenticationmethods publickey$' || fail "sshd accepts non-key logins"
  sshd -T 2>/dev/null | grep -qi '^passwordauthentication no' && pass "ssh passwords disabled" \
    || fail "ssh hardening not effective"
fi
pass "app reachable only by tor (Unix socket), no Server header, no outbound IP"

step "distribution's own tor service stays off"
# Debian's tor-generator links tor@default under tor.service.wants (shown as
# "enabled-runtime"); it can only start via tor.service, so that must be off.
for u in tor.service tor@default.service; do
  systemctl is-active --quiet "$u" 2>/dev/null && fail "$u is running (the default client tor must be off)"
done
[ "$(systemctl is-enabled tor.service 2>/dev/null)" = enabled ] && fail "tor.service enabled at boot"
pass "no default client tor running"

step "kernel, crash-dump and log hardening"
[ -f /etc/sysctl.d/zz-onionlab.conf ] || fail "sysctl drop-in missing"
grep -q '^net.ipv4.tcp_timestamps = 0' /etc/sysctl.d/zz-onionlab.conf || fail "timestamps not in drop-in"
if [ -w /proc/sys/net/ipv4/tcp_timestamps ]; then
  [ "$(cat /proc/sys/net/ipv4/tcp_timestamps)" = 0 ] || fail "TCP timestamps still on"
else
  echo "  (container mounts /proc/sys read-only: live value not checkable; drop-in applies at boot)"
fi
grep -q '^Storage=none' /etc/systemd/coredump.conf.d/zz-onionlab.conf || fail "coredump storage not off"
for u in onionlab-tor onionlab-app; do
  [ "$(systemctl show -p LimitCORE --value $u)" = 0 ] || fail "$u may dump core"
done
grep -q '^Storage=volatile' /etc/systemd/journald.conf.d/zz-onionlab.conf || fail "journal not volatile"
pass "no core dumps; TCP timestamps off; logs in memory only"

step "watchdog and update units run under their own sandbox"
systemctl start onionlab-watchdog.service || { journalctl -u onionlab-watchdog -n 20 --no-pager; fail "watchdog unit"; }
pass "watchdog unit ran clean"

step "updates go only through a separate, short-lived Tor client"
systemctl start onionlab-update.service || { tail -30 /run/onionlab-log/admin.log; fail "update unit"; }
grep -q "update tor client ready" /run/onionlab-log/admin.log \
  && pass "update ran through Tor" || { tail -20 /run/onionlab-log/admin.log; fail "update did not use Tor"; }
pgrep -f '[u]pdate-client' >/dev/null && fail "update tor client still running"
for t in apt-daily.timer apt-daily-upgrade.timer dnf-makecache.timer dnf5-makecache.timer; do
  case "$(systemctl is-enabled "$t" 2>/dev/null)" in
    enabled|enabled-runtime) fail "$t still enabled (would update directly)" ;;
  esac
  systemctl is-active --quiet "$t" && fail "$t still active (would update directly)"
done
pass "update tor client stopped; distribution update timers off"

step "reachability from a separate tor client over the real network"
client_tor ""
fetch "$URL/" || { cat /tmp/curlerr; fail "onion not reachable"; }
grep -q "Hello, world." /tmp/page && pass "hello world served over tor" || fail "unexpected page"

step "client authorization: unauthorized clients are refused"
onionlab client-auth add --name ci > /tmp/ca.out || { cat /tmp/ca.out; fail "client-auth add"; }
PRIV=$(sed -n 's/.*descriptor:x25519:\([A-Z2-7]*\).*/\1/p' /tmp/ca.out | head -1)
[ -n "$PRIV" ] || fail "no private key printed"
client_tor ""     # fresh client: no cached descriptor, no key
if curl -sS --max-time 90 --socks5-hostname 127.0.0.1:39050 "$URL/" >/dev/null 2>&1; then
  fail "service reachable WITHOUT client authorization"
fi
pass "unauthorized client refused"
mkdir -p /tmp/auth && chmod 700 /tmp/auth
echo "${ADDR%.onion}:descriptor:x25519:$PRIV" > /tmp/auth/ci.auth_private
client_tor /tmp/auth
fetch "$URL/" || { cat /tmp/curlerr; fail "authorized client could not connect"; }
pass "authorized client served"
onionlab client-auth remove ci --yes >/dev/null
stop_client_tor

step "watchdog heals a dead app and a dead tor"
# A scheduled watchdog run may hold the repair lock at that moment (repairs
# are then postponed, by design): retry for up to a minute.
heal_until_active() {
  n=0
  while [ $n -lt 12 ]; do
    onionlab check --heal --quiet || true
    systemctl is-active --quiet "$1" && return 0
    n=$((n + 1)); sleep 5
  done
  return 1
}
systemctl kill -s KILL onionlab-app; sleep 1
systemctl stop onionlab-app
heal_until_active onionlab-app && pass "app restarted" || fail "app not healed"
systemctl stop onionlab-tor
heal_until_active onionlab-tor && pass "tor restarted" || fail "tor not healed"
i=0; until onionlab status -q >/dev/null 2>&1; do i=$((i+1)); [ $i -lt 120 ] || fail "not healthy after heal"; sleep 3; done
pass "healthy again after heal"

step "firewall flushed by another tool is restored"
nft delete table inet onionlab
onionlab check --heal --quiet || true
nft list table inet onionlab >/dev/null 2>&1 && pass "firewall restored" || fail "firewall not restored"

step "re-run installer is idempotent"
"$SRC/install.sh" -y -q ${EXTRA_INSTALL_ARGS:-} > /tmp/install2.out 2>&1 || { cat /tmp/install2.out; fail "re-install"; }
grep -q "^$URL\$" /tmp/install2.out && pass "same address after re-run" || fail "address changed"

step "identity export / import (the vanity-address path)"
onionlab identity export /tmp/id-orig >/dev/null
[ "$(cat /tmp/id-orig/hostname)" = "$ADDR" ] || fail "export hostname mismatch"
# A fresh identity in tor's own format (exactly what mkp224o writes).
mkdir -p /tmp/newid/data /tmp/newid/hs && chmod 700 /tmp/newid/data /tmp/newid/hs
timeout 15 tor --defaults-torrc /dev/null --ignore-missing-torrc -f /nonexistent --SocksPort 0 \
  --DisableNetwork 1 --DataDirectory /tmp/newid/data --HiddenServiceDir /tmp/newid/hs \
  --HiddenServicePort "80 127.0.0.1:9" >/dev/null 2>&1 || true
NEW=$(cat /tmp/newid/hs/hostname)
onionlab identity import /tmp/newid/hs --yes > /tmp/imp.out 2>&1 || { cat /tmp/imp.out; fail "import"; }
[ "$(onionlab address)" = "http://$NEW" ] || fail "address not switched"
client_tor ""
# A brand-new address: its descriptor may take several minutes to reach the
# directories a client asks (more over bridges), so allow ~15 minutes.
fetch "http://$NEW/" 30 || { cat /tmp/curlerr; fail "imported identity not reachable"; }
pass "imported identity published and reachable: $NEW"
stop_client_tor
onionlab identity import /tmp/id-orig --yes >/dev/null || fail "re-import original"
[ "$(onionlab address)" = "$URL" ] && pass "original identity restored" || fail "restore"
# The configured route: [tor] identity names a key folder in the repository.
mkdir -p "$SRC/identity" && cp -r /tmp/newid/hs "$SRC/identity/demo.onion"
chmod 700 "$SRC/identity" "$SRC/identity/demo.onion"
cp "$SRC/config/onionlab.ini" /tmp/ini.orig
sed -i 's|^identity =.*|identity = identity/demo.onion|' "$SRC/config/onionlab.ini"
"$SRC/install.sh" -y -q ${EXTRA_INSTALL_ARGS:-} > /tmp/install-id.out 2>&1 || { cat /tmp/install-id.out; fail "install with [tor] identity"; }
grep -q "^http://$NEW\$" /tmp/install-id.out && pass "configured key folder used ([tor] identity)" \
  || { cat /tmp/install-id.out; fail "[tor] identity ignored"; }
cp /tmp/ini.orig "$SRC/config/onionlab.ini"; rm -rf "$SRC/identity"
onionlab identity import /tmp/id-orig --yes >/dev/null || fail "restore after config test"
printf 'x' >> /tmp/newid/hs/hs_ed25519_secret_key
onionlab identity import /tmp/newid/hs --yes >/dev/null 2>&1 && fail "corrupt key accepted"
pass "corrupt key rejected"

step "uninstall keeps identity; reinstall restores the same address"
onionlab uninstall -y >/dev/null
for u in onionlab-tor onionlab-app; do id "$u" >/dev/null 2>&1 && fail "user $u left behind"; done
nft list table inet onionlab >/dev/null 2>&1 && fail "firewall left behind"
[ ! -e /etc/ssh/sshd_config.d/10-onionlab-hardening.conf ] || fail "sshd drop-in left behind"
[ ! -e /etc/systemd/system/onionlab-tor.service ] || fail "unit left behind"
[ ! -e /run/onionlab-log ] || fail "logs left behind"
"$SRC/install.sh" -y -q ${EXTRA_INSTALL_ARGS:-} > /tmp/install3.out 2>&1 || { cat /tmp/install3.out; fail "reinstall"; }
grep -q "^$URL\$" /tmp/install3.out && pass "identity preserved across uninstall" || fail "identity lost"

step "purge"
onionlab uninstall -y --purge --remove-packages >/dev/null
[ ! -e /var/lib/onionlab-tor ] || fail "identity not purged"
hash -r 2>/dev/null || true   # dash caches command paths: forget the removed binary
command -v tor >/dev/null 2>&1 && fail "tor package not removed"
for f in /etc/sysctl.d/zz-onionlab.conf /etc/systemd/coredump.conf.d/zz-onionlab.conf \
         /etc/systemd/journald.conf.d/zz-onionlab.conf; do
  [ -e "$f" ] && fail "$f left behind by uninstall"
done
for t in apt-daily.timer apt-daily-upgrade.timer dnf-makecache.timer; do
  if systemctl cat "$t" >/dev/null 2>&1; then
    case "$(systemctl is-enabled "$t" 2>/dev/null)" in
      enabled|static|alias) ;;
      *) fail "$t was not re-enabled by uninstall" ;;
    esac
  fi
done
pass "purged"
printf '\nALL TESTS PASSED\n'
