#!/bin/sh
# End-to-end test for OpenRC systems (Alpine). Run as root inside the container.
set -eu
SRC=/src
CLIENT_DIR=/tmp/client-tor
pass() { printf '\033[32mPASS\033[0m %s\n' "$*"; }
fail() { printf '\033[31mFAIL\033[0m %s\n' "$*"; exit 1; }
step() { printf '\n==== %s\n' "$*"; }

client_tor() {
  [ -f "$CLIENT_DIR/pid" ] && kill "$(cat "$CLIENT_DIR/pid")" 2>/dev/null && sleep 1
  rm -rf "$CLIENT_DIR"; mkdir -p "$CLIENT_DIR/data"; chmod 700 "$CLIENT_DIR/data"
  tor --defaults-torrc /dev/null --ignore-missing-torrc -f /nonexistent --SocksPort 39050 \
      --DataDirectory "$CLIENT_DIR/data" --RunAsDaemon 1 --PidFile "$CLIENT_DIR/pid" \
      --Log "notice file $CLIENT_DIR/log" ${1:+--ClientOnionAuthDir "$1"} >/dev/null
  i=0; until grep -q "Bootstrapped 100%" "$CLIENT_DIR/log" 2>/dev/null; do
    i=$((i + 1)); [ $i -lt 180 ] || fail "client tor did not bootstrap"; sleep 1; done
}
fetch() {
  n=0; while [ $n -lt 6 ]; do
    [ "$(curl -sS --max-time 90 --socks5-hostname 127.0.0.1:39050 -o /tmp/page -w '%{http_code}' "$1" 2>/tmp/curlerr)" = 200 ] && return 0
    n=$((n + 1)); sleep 10; done; return 1
}

mkdir -p /root/.ssh && chmod 700 /root/.ssh
echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF8eNLcJ1Wkx3oX9WkxG2tXvYFq2v7n4lE0Yq8j3Jm1Q test@ci" > /root/.ssh/authorized_keys

step "install"
"$SRC/install.sh" -y -q --allow-direct --allow-weaker --bridges none > /tmp/install.out 2>&1 || { cat /tmp/install.out; fail "install"; }
URL=$(grep -m1 '^http://' /tmp/install.out); ADDR=${URL#http://}
pass "installed: $URL"
onionlab status || fail "status"
pass "status clean"
uid_of() {   # uid of the first process whose command line contains $1
  for d in /proc/[0-9]*; do
    if tr '\0' ' ' < "$d/cmdline" 2>/dev/null | grep -v supervise-daemon | grep -q -- "$1"; then
      awk '/^Uid:/ {print $2}' "$d/status"; return; fi
  done
}
[ "$(uid_of 'lib/onionlab/onionlab-app')" = "$(id -u onionlab-app)" ] && pass "app runs as onionlab-app" || fail "app user"
[ "$(uid_of '/etc/onionlab/torrc --RunAsDaemon')" = "$(id -u onionlab-tor)" ] && pass "tor runs as onionlab-tor" || fail "tor user"
nft list table inet onionlab >/dev/null && pass "firewall loaded" || fail "firewall"
[ -x /etc/periodic/15min/onionlab-watchdog ] && pass "watchdog cron installed" || fail "watchdog cron"

step "reachability over tor"
client_tor ""
fetch "$URL/" || { cat /tmp/curlerr; fail "not reachable"; }
grep -q "Hello, world." /tmp/page && pass "hello world over tor" || fail "page"

step "client authorization"
onionlab client-auth add --name ci > /tmp/ca.out || { cat /tmp/ca.out; fail "add"; }
PRIV=$(sed -n 's/.*descriptor:x25519:\([A-Z2-7]*\).*/\1/p' /tmp/ca.out | head -1)
client_tor ""
curl -sS --max-time 90 --socks5-hostname 127.0.0.1:39050 "$URL/" >/dev/null 2>&1 && fail "reachable without auth"
pass "unauthorized refused"
mkdir -p /tmp/auth; chmod 700 /tmp/auth
echo "${ADDR%.onion}:descriptor:x25519:$PRIV" > /tmp/auth/ci.auth_private
client_tor /tmp/auth
fetch "$URL/" || fail "authorized client refused"
pass "authorized served"

step "watchdog heals"
rc-service onionlab-app stop >/dev/null 2>&1
onionlab check --heal --quiet || true
rc-service onionlab-app status >/dev/null 2>&1 && pass "app healed" || fail "app not healed"

step "uninstall/reinstall keeps identity, purge"
onionlab uninstall -y >/dev/null
id onionlab-tor >/dev/null 2>&1 && fail "user left"
"$SRC/install.sh" -y -q --allow-direct --allow-weaker --bridges none > /tmp/install2.out 2>&1 || { cat /tmp/install2.out; fail "reinstall"; }
grep -q "^$URL\$" /tmp/install2.out && pass "identity preserved" || fail "identity lost"
onionlab uninstall -y --purge --remove-packages >/dev/null
[ ! -e /var/lib/onionlab-tor ] && pass "purged" || fail "not purged"
printf '\nALL TESTS PASSED\n'
