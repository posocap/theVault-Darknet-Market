#!/bin/sh
# onionlab installer bootstrap.
#
# Ensures a Python >= 3.9 interpreter exists, then hands over to the Python
# installer (admin/onionlab_admin/install.py), which does all the real work.
# POSIX sh on purpose: it must run before anything else is installed.
#
# Usage: sudo ./install.sh [options]      (see: ./install.sh --help)

set -eu
# A fixed search path: nothing from the caller's environment chooses binaries.
PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH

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

# Verify an offline bundle before using any of it: its SHA256SUMS must carry
# an SSH signature (ssh-keygen -Y sign) by a key in root's or the invoking
# admin's authorized_keys, every listed file must match, and it must be built
# for this exact system.
verify_bundle() {
  b=$1
  command -v ssh-keygen >/dev/null 2>&1 || die "ssh-keygen is needed to verify the bundle"
  [ -f "$b/SHA256SUMS.sig" ] || die "the offline bundle is not signed; rebuild it with your SSH key"
  # Signers: a strict SUBSET of what the Python verifier (and sshd) accept,
  # so this early check can never trust a key the full check would refuse:
  # root's keys only, judged by sshd's own settings for root (Match blocks
  # included), plain key lines only (no options), files passing StrictModes,
  # not revoked, and of a type sshd accepts.
  command -v sshd >/dev/null 2>&1 || die "sshd is needed to decide whose keys may sign the bundle"
  mkdir -p /run/sshd 2>/dev/null || true
  # Match blocks are judged for the address this install runs over, as the
  # Python check does (127.0.0.1 when not over SSH).
  caddr=$(printf '%s' "${SSH_CONNECTION:-}" | awk '{print $1}')
  case "$caddr" in ""|*[!0-9a-fA-F:.]*) caddr=127.0.0.1 ;; esac
  conf=$(sshd -T -C "user=root,host=localhost,addr=$caddr" 2>/dev/null) \
    || die "cannot read the sshd configuration"
  rhome=$(getent passwd root | cut -d: -f6)
  case "$rhome" in /*) ;; *) nope_home=1; rhome=/root ;; esac
  get() { printf '%s\n' "$conf" | awk -v k="$1" '$1==k {sub($1" ", ""); print; exit}'; }
  nope() { die "Python 3 is missing and $1: install python3 first (or log in as root with a key)"; }
  case "$(get permitrootlogin)" in yes|prohibit-password|without-password) ;; *)
    nope "root cannot log in with a key here" ;; esac
  case "$(get authorizedkeyscommand)" in ""|none) ;; *) nope "keys come from AuthorizedKeysCommand" ;; esac
  [ "$(get pubkeyauthentication)" != no ] || nope "sshd does not accept keys (PubkeyAuthentication no)"
  [ -z "${nope_home:-}" ] || nope "root has no home directory"
  case "$(getent passwd root | cut -d: -f7)" in */nologin|*/false|"") nope "root has no login shell" ;; esac
  if [ "$(get usepam)" != yes ] && grep -q '^root:!' /etc/shadow 2>/dev/null; then
    nope "root is locked"
  fi
  rgroups=$(id -Gn root)
  # Both errs toward refusing (this check must be a subset of sshd's):
  # Deny lists match on the user part even of user@host patterns and ignore
  # negations; Allow lists ignore user@host patterns and fail on any
  # negation that matches (sshd: a matching !pattern fails the whole list).
  pdeny() { # $1 = name, rest = patterns
    n=$1; shift
    for pat in "$@"; do
      pat=${pat%%@*}
      case "$pat" in '!'*) continue ;; esac
      case "$n" in $pat) return 0 ;; esac
    done
    return 1
  }
  pallow() {
    n=$1; shift
    for pat in "$@"; do
      case "$pat" in '!'*) case "$n" in ${pat#!}) return 1 ;; esac ;; esac
    done
    for pat in "$@"; do
      case "$pat" in *@*|'!'*) continue ;; esac
      case "$n" in $pat) return 0 ;; esac
    done
    return 1
  }
  set -f
  du=$(get denyusers); dg=$(get denygroups); au=$(get allowusers); ag=$(get allowgroups)
  # shellcheck disable=SC2086
  { [ -n "$du" ] && pdeny root $du; } && nope "root is in DenyUsers"
  for g in $rgroups; do { [ -n "$dg" ] && pdeny "$g" $dg; } && nope "a root group is in DenyGroups"; done
  # shellcheck disable=SC2086
  if [ -n "$au" ] && ! pallow root $au; then nope "root is not in AllowUsers"; fi
  if [ -n "$ag" ]; then
    okg=no; for g in $rgroups; do pallow "$g" $ag && okg=yes; done
    [ "$okg" = yes ] || nope "no root group is in AllowGroups"
  fi
  set +f
  algos=$(get pubkeyacceptedalgorithms)
  revoked=$(get revokedkeys)
  allowed=$(mktemp)
  for f in $(get authorizedkeysfile); do
    f=$(printf '%s' "$f" | sed "s|%h|$rhome|g; s|%u|root|g; s|%%|%|g")
    case "$f" in /*) ;; *) f="$rhome/$f" ;; esac
    [ -f "$f" ] || continue
    unsafe=no; p=$f
    while :; do
      [ "$(stat -c %u "$p")" = 0 ] || unsafe=yes
      case "$(stat -c %a "$p")" in *[2367]?|*[2367]) unsafe=yes ;; esac
      [ "$p" = "$rhome" ] || [ "$p" = / ] && break
      p=$(dirname "$p")
    done
    [ "$unsafe" = no ] || continue          # sshd's StrictModes would ignore it
    grep -E '^(ssh-(ed25519|rsa)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com) [A-Za-z0-9+/]{60,}=*' "$f" \
      | while read -r ktype kdata _rest; do
          case ",$algos," in
            ,,) ;;
            *",$ktype,"*) ;;
            *) [ "$ktype" = ssh-rsa ] && case ",$algos," in *,rsa-sha2-512,*|*,rsa-sha2-256,*) ;; *) continue ;; esac \
               || continue ;;
          esac
          if [ -n "$revoked" ] && [ "$revoked" != none ]; then
            [ -f "$revoked" ] || continue
            t=$(mktemp); printf '%s %s\n' "$ktype" "$kdata" > "$t"
            ssh-keygen -Q -f "$revoked" "$t" 2>/dev/null | grep -q ': ok$' || { rm -f "$t"; continue; }
            rm -f "$t"
          fi
          printf 'admin namespaces="package-bundle" %s %s\n' "$ktype" "$kdata"
        done >> "$allowed"
  done
  [ -s "$allowed" ] || { rm -f "$allowed"; die "no usable root SSH key to verify the bundle against"; }
  ssh-keygen -Y verify -f "$allowed" -I admin -n package-bundle -s "$b/SHA256SUMS.sig" \
    < "$b/SHA256SUMS" >/dev/null 2>&1 || { rm -f "$allowed"; die "the offline bundle's signature does not match any administrator key"; }
  rm -f "$allowed"
  (cd "$b" && sha256sum -c --quiet --strict SHA256SUMS) \
    || die "the offline bundle failed its checksum verification; rebuild it"
  # Nothing unlisted, no symlinks.
  [ -z "$(find "$b" -type l | head -1)" ] || die "the offline bundle contains a symlink"
  listed=$(mktemp)
  { sed 's/^[0-9a-f]\{64\}  //' "$b/SHA256SUMS"; printf '%s\n' manifest.json manifest.json.sig SHA256SUMS SHA256SUMS.sig; } | sort -u > "$listed"
  extra=$(cd "$b" && find . -type f | sed 's|^\./||' | sort | comm -23 - "$listed" | head -1)
  rm -f "$listed"
  [ -z "$extra" ] || die "the offline bundle contains an unlisted file: $extra"
  barch=$(sed -n 's/^ *"arch": "\(.*\)",*$/\1/p' "$b/manifest.json" | head -1)
  case "$(uname -m)" in x86_64|amd64) march=amd64 ;; aarch64|arm64) march=arm64 ;; *) march=unknown ;; esac
  case "$barch" in x86_64|amd64) barch=amd64 ;; aarch64|arm64) barch=arm64 ;; esac
  [ "$barch" = "$march" ] || die "the offline bundle is for $barch, this machine is $(uname -m)"
  created=$(sed -n 's/^ *"created": \([0-9]*\),*$/\1/p' "$b/manifest.json" | head -1)
  [ -n "$created" ] && [ $(( $(date +%s) - created )) -lt $((180 * 86400)) ] \
    || die "the offline bundle is older than 180 days (stale packages); rebuild it"
  # shellcheck disable=SC1091
  . /etc/os-release
  bid=$(sed -n 's/^ *"id": "\(.*\)",*$/\1/p' "$b/manifest.json" | head -1)
  bver=$(sed -n 's/^ *"version": "\(.*\)",*$/\1/p' "$b/manifest.json" | head -1)
  [ "$bid" = "$ID" ] || die "the offline bundle is for $bid, this system is $ID"
  # Same rule as the Python verifier: exact version, except RHEL-family minor
  # releases (which share one repository per major version).
  if [ "$VERSION_ID" != "$bver" ]; then
    case "$ID" in rhel|centos|rocky|almalinux|ol) [ "${VERSION_ID%%.*}" = "$bver" ] || ok_v=no ;; *) ok_v=no ;; esac
  fi
  [ "${ok_v:-yes}" = yes ] || die "the offline bundle is for $bid $bver, this system is $ID $VERSION_ID"
  now=$(date +%s)
  [ "$created" -le $((now + 86400)) ] || die "the offline bundle claims to be from the future; rebuild it"
}

install_python() {
  [ -r /etc/os-release ] || die "cannot identify this system (/etc/os-release missing)"
  # shellcheck disable=SC1091
  . /etc/os-release
  say "installing Python 3 (needed by the installer)"
  B="$REPO/bundle"
  if [ -e "$B/manifest.json" ]; then
    verify_bundle "$B"
    if command -v apt-get >/dev/null 2>&1; then
      T=$(mktemp -d)
      mkdir -p "$T/parts" "$T/lists/partial"
      # trusted=yes only after the signature and every checksum were verified.
      echo "deb [trusted=yes] file:$B/pkgs ./" > "$T/parts/bundle.list"
      set -- -o Dir::Etc::SourceList=/dev/null -o "Dir::Etc::SourceParts=$T/parts" \
             -o "Dir::State::Lists=$T/lists" -o APT::Sandbox::User=root
      DEBIAN_FRONTEND=noninteractive apt-get "$@" update -q \
        && DEBIAN_FRONTEND=noninteractive apt-get "$@" install -y -q --no-install-recommends python3
      rm -rf "$T"
    elif command -v dnf >/dev/null 2>&1; then
      T=$(mktemp -d)
      KEYS=$(for k in "$B"/meta/keys/*; do [ -f "$k" ] && printf 'file://%s ' "$k"; done)
      [ -n "$KEYS" ] || die "the offline bundle carries no signing keys; rebuild it"
      printf '[bundle]\nname=bundle\nbaseurl=file://%s/pkgs\ngpgcheck=1\ngpgkey=%s\n' "$B" "$KEYS" \
        > "$T/bundle.repo"
      dnf -y -q --setopt=reposdir="$T" install python3
      rm -rf "$T"
    else
      die "the offline bundle does not match this system's package manager"
    fi
    return
  fi
  case " $* " in *" --allow-direct "*) ;; *)
    die "Python 3 is missing and there is no offline bundle: installing it would download
  packages directly from this server (visible to its provider). Build a bundle on your
  computer (python3 wizard.py bundle), or accept direct downloads with --allow-direct" ;;
  esac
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

PY=$(find_python) || { install_python "$@"; PY=$(find_python) || die "Python >= 3.9 is required"; }

exec "$PY" -I -B "$REPO/admin/onionlab" install --repo "$REPO" "$@"
