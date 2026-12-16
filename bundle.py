#!/usr/bin/env python3
"""Build an offline package bundle for a target server, on your own computer.

    python3 bundle.py --target debian:13            (or: python3 wizard.py bundle ...)
    python3 bundle.py --target fedora:43 --arch arm64
    python3 bundle.py --target rocky:9 --proxy socks5h://127.0.0.1:9050

The installer then needs no network access for packages: the hosting
provider never sees the server fetch tor or anything from torproject.org.

How the download is disguised on *this* computer:
  * Downloads go through Tor when a local Tor SOCKS port answers (9050 or
    9150; or --proxy), so your own network sees only Tor.
  * A random number of randomly chosen everyday packages (decoys) is
    downloaded in the same shuffled batch, so the set fetched here does not
    match what ends up on the server. Decoys are discarded afterwards.

Packages are resolved and downloaded inside a disposable container of the
target distribution (podman or docker), with that distribution's own
signature checking. The full dependency closure is shipped, so the server
can install even when its own packages are older; it installs only what is
missing. A SHA256SUMS file and manifest.json let the installer verify every
file before using any of it.

Supported targets: debian, ubuntu, fedora, rocky, almalinux, centos (stream).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "admin"))
from onionlab_admin import bridges as bridgelib  # noqa: E402  (parse_line only)

OUT = os.path.join(HERE, "bundle")
TOR_KEY_FPR = "A3C4F0F979CAA22CDBA8F512EE8CBC9E886DDD89"
MOAT = "https://bridges.torproject.org/moat/circumvention/settings"
MOAT_DEFAULTS = "https://bridges.torproject.org/moat/circumvention/defaults"

IMAGES = {
    "debian": "docker.io/library/debian:{v}",
    "ubuntu": "docker.io/library/ubuntu:{v}",
    "fedora": "registry.fedoraproject.org/fedora:{v}",
    "rocky": "docker.io/rockylinux/rockylinux:{v}",
    "almalinux": "docker.io/library/almalinux:{v}",
    "centos": "quay.io/centos/centos:stream{v}",
}
FAMILY = {"debian": "deb", "ubuntu": "deb", "fedora": "rpm", "rocky": "rpm",
          "almalinux": "rpm", "centos": "rpm"}

# What the server may need. Optional ones are skipped where not packaged.
NEEDED = {
    "deb": ["tor", "openssl", "ca-certificates", "nftables", "chrony", "unattended-upgrades",
            "python3", "deb.torproject.org-keyring"],
    "rpm": ["tor", "openssl", "ca-certificates", "nftables", "chrony", "python3",
            "policycoreutils-python-utils"],
}
OPTIONAL = {"deb": ["lyrebird", "obfs4proxy", "policycoreutils-python-utils"],
            "rpm": ["lyrebird", "obfs4"]}

# Everyday server packages; a random subset is downloaded alongside.
DECOYS = {
    "deb": ["htop", "tmux", "jq", "rsync", "git", "vim", "curl", "wget", "zstd", "ncdu", "tree",
            "strace", "lsof", "mtr-tiny", "iperf3", "nginx", "postgresql-client", "redis-tools",
            "sqlite3", "unzip", "zip", "bzip2", "screen", "nano", "file", "bc", "dnsutils",
            "whois", "tcpdump", "socat", "netcat-openbsd", "sysstat", "iotop", "logrotate",
            "fail2ban", "certbot", "python3-requests", "python3-yaml", "make", "gcc",
            "apache2-utils", "rclone", "restic", "borgbackup", "ufw", "git-lfs", "nodejs",
            "php-cli", "composer", "mariadb-client", "imagemagick", "ffmpeg", "exiftool"],
    "rpm": ["htop", "tmux", "jq", "rsync", "git", "vim-enhanced", "curl", "wget", "zstd", "ncdu",
            "tree", "strace", "lsof", "mtr", "iperf3", "nginx", "postgresql", "redis", "sqlite",
            "unzip", "zip", "bzip2", "screen", "nano", "file", "bc", "bind-utils", "whois",
            "tcpdump", "socat", "nmap-ncat", "sysstat", "iotop", "logrotate", "fail2ban",
            "certbot", "python3-requests", "python3-pyyaml", "make", "gcc", "httpd-tools",
            "rclone", "restic", "git-lfs", "nodejs", "php-cli", "mariadb", "ImageMagick",
            "perl-Image-ExifTool", "firewalld", "cockpit"],
}

DEB_SCRIPT = r"""
set -eu
export DEBIAN_FRONTEND=noninteractive
P="$PROXY"
APT="apt-get -q -o Acquire::Retries=5"
[ -n "$P" ] && APT="$APT -o Acquire::http::Proxy=$P -o Acquire::https::Proxy=$P"
$APT update >/dev/null
# Tools used only inside this container.
$APT install -y --no-install-recommends ca-certificates curl gpg apt-utils >/dev/null
. /etc/os-release
ARCH=$(dpkg --print-architecture)
mkdir -p /out/meta /work/all
if [ "$TORREPO" = 1 ]; then
  CURL="curl -fsS --retry 5"; [ -n "$P" ] && CURL="$CURL --proxy $P"
  if $CURL https://deb.torproject.org/torproject.org/dists/$VERSION_CODENAME/Release \
       | grep -q "^Architectures:.* $ARCH"; then
    $CURL -o /tmp/tor.asc https://deb.torproject.org/torproject.org/$FPR.asc
    FP=$(gpg --batch --with-colons --show-keys --with-fingerprint /tmp/tor.asc \
         | awk -F: '$1=="pub"{n++; want=1; next} $1=="fpr"&&want{print $10; want=0}')
    [ "$FP" = "$FPR" ] || { echo "Tor Project key fingerprint mismatch: $FP" >&2; exit 1; }
    gpg --batch --dearmor < /tmp/tor.asc > /out/meta/tor-keyring.gpg
    printf 'Types: deb\nURIs: https://deb.torproject.org/torproject.org\nSuites: %s\nComponents: main\nArchitectures: %s\nSigned-By: /usr/share/keyrings/deb.torproject.org-keyring.gpg\n' \
      "$VERSION_CODENAME" "$ARCH" > /etc/apt/sources.list.d/tor.sources
    cp /out/meta/tor-keyring.gpg /usr/share/keyrings/deb.torproject.org-keyring.gpg
    $APT update >/dev/null
  else
    echo "note: Tor Project repository has no $VERSION_CODENAME/$ARCH build; using $ID's tor" >&2
  fi
fi
avail() { for p in "$@"; do apt-cache show --no-all-versions "$p" >/dev/null 2>&1 && echo "$p"; done; true; }
closure() {
  apt-cache depends --recurse --no-recommends --no-suggests --no-conflicts --no-breaks \
    --no-replaces --no-enhances "$@" | grep -E '^[a-z0-9]' | sort -u
}
NEED=$(avail $NEEDED $OPTIONAL)
for p in $REQUIRED; do
  echo "$NEED" | grep -qx "$p" || { echo "required package not available: $p" >&2; exit 1; }
done
DEC=$(avail $DECOYS)
closure $NEED > /work/need.txt
# Debian keeps virtual names in the closure; keep only real, downloadable ones.
REAL=$(avail $(cat /work/need.txt))
echo "$REAL" > /work/need.txt
ALL=$( (echo "$REAL"; closure $DEC) | sort -u | shuf)
cd /work/all && $APT download $ALL >/dev/null 2>&1 || {
  # One unavailable decoy must not stop the batch: retry one by one.
  for p in $ALL; do $APT download "$p" >/dev/null 2>&1 || true; done; }
mkdir -p /out/pkgs
for p in $REAL; do
  f=$(ls /work/all/"$p"_*.deb 2>/dev/null | head -1)
  [ -n "$f" ] || { echo "missing download: $p" >&2; exit 1; }
  cp "$f" /out/pkgs/
done
cd /out/pkgs && apt-ftparchive packages . > Packages
echo "$NEED" > /out/meta/top.txt
echo "$ARCH" > /out/meta/arch
"""

# Run in a FRESH container of the target with no network and only the
# bundle: proves the packages install from the bundle alone.
DEB_PROOF = r"""
set -eu
mkdir -p /tmp/p/lists/partial /tmp/p/parts
echo "deb [trusted=yes] file:/b/pkgs ./" > /tmp/p/parts/b.list
O="-o Dir::Etc::SourceList=/dev/null -o Dir::Etc::SourceParts=/tmp/p/parts -o Dir::State::Lists=/tmp/p/lists -o APT::Sandbox::User=root"
apt-get -q $O update >/dev/null
apt-get -q -s $O install --no-install-recommends $(cat /b/meta/top.txt)
"""

RPM_PROOF = r"""
set -eu
KEYS=$(for k in /b/meta/keys/*; do [ -f "$k" ] && printf 'file://%s ' "$k"; done)
[ -n "$KEYS" ] || { echo "no distribution signing keys in the bundle" >&2; exit 1; }
mkdir -p /tmp/p
printf '[b]\nname=b\nbaseurl=file:///b/pkgs\ngpgcheck=1\ngpgkey=%s\n' "$KEYS" > /tmp/p/b.repo
dnf -y -q --setopt=reposdir=/tmp/p --setopt=install_weak_deps=False --noplugins \
  --setopt=tsflags=test install $(cat /b/meta/top.txt)
"""

RPM_SCRIPT = r"""
set -eu
P="$PROXY"
DNF="dnf -y -q --setopt=install_weak_deps=False --setopt=retries=5"
[ -n "$P" ] && DNF="$DNF --setopt=proxy=$P"
. /etc/os-release
mkdir -p /out/meta /work/all /out/pkgs
if [ "$ID" != fedora ]; then
  $DNF install epel-release >/dev/null
  NEEDED="$NEEDED epel-release"
fi
dnf --version 2>/dev/null | grep -q '^dnf5' || $DNF install dnf-plugins-core >/dev/null
$DNF install createrepo_c >/dev/null
avail() { for p in "$@"; do $DNF -C repoquery --qf '%{name}\n' --latest-limit 1 "$p" 2>/dev/null | grep -qx "$p" && echo "$p"; done; true; }
$DNF makecache >/dev/null
NEED=$(avail $NEEDED $OPTIONAL)
for p in $REQUIRED; do
  echo "$NEED" | grep -qx "$p" || { echo "required package not available: $p" >&2; exit 1; }
done
DEC=$(avail $DECOYS)
$DNF download --resolve --alldeps --url $NEED 2>/dev/null | grep -E '\.rpm$' \
  | sed 's|.*/||' | sort -u > /work/need.txt
[ -s /work/need.txt ] || { echo "could not resolve the package set" >&2; exit 1; }
ALL=$(printf '%s\n' $NEED $DEC | shuf)
$DNF download --resolve --alldeps --destdir /work/all $ALL >/dev/null 2>&1 || {
  for p in $NEED; do $DNF download --resolve --alldeps --destdir /work/all "$p" >/dev/null; done
  for p in $DEC; do $DNF download --resolve --destdir /work/all "$p" >/dev/null 2>&1 || true; done; }
while read -r f; do
  [ -f "/work/all/$f" ] || { echo "missing download: $f" >&2; exit 1; }
  cp "/work/all/$f" /out/pkgs/
done < /work/need.txt
createrepo_c -q /out/pkgs
mkdir -p /out/meta/keys && cp /etc/pki/rpm-gpg/RPM-GPG-KEY-* /out/meta/keys/ 2>/dev/null || true
echo "$NEED" > /out/meta/top.txt
uname -m > /out/meta/arch
"""


def die(msg: str) -> None:
    print("error: " + msg, file=sys.stderr)
    sys.exit(1)


def engine() -> str:
    for name in ("podman", "docker"):
        if shutil.which(name):
            return name
    die("podman or docker is needed to build a bundle")


def is_tor_socks(host: str, port: int) -> bool:
    """Tor's SOCKS port answers an HTTP request with 'Tor is not an HTTP
    Proxy': a cheap way to know it is Tor and not some other proxy."""
    try:
        with socket.create_connection((host, port), timeout=3) as sock:
            sock.sendall(b"GET / HTTP/1.0\r\n\r\n")
            return b"Tor is not an HTTP Proxy" in sock.recv(512)
    except OSError:
        return False


def local_tor_proxy() -> str:
    for port in (9050, 9150):
        if is_tor_socks("127.0.0.1", port):
            return "socks5h://127.0.0.1:%d" % port
    return ""


def default_sign_key() -> str:
    for name in ("id_ed25519", "id_ecdsa", "id_ed25519_sk", "id_rsa"):
        path = os.path.expanduser("~/.ssh/" + name)
        if os.path.exists(path):
            return path
    return ""


def sign(path: str, key: str) -> None:
    """ssh-keygen -Y sign: the server accepts the bundle only if this key is
    one of its administrators' authorized keys. With only key.pub present,
    ssh-agent does the signing."""
    if subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", key, "-n", "package-bundle",
                       path]).returncode != 0:
        die("signing %s with %s failed" % (os.path.basename(path), key))


def pull(eng: str, image: str, proxy: str) -> str:
    """Pull through the proxy too, so the image download is not direct;
    return the image digest (recorded in the manifest)."""
    env = dict(os.environ)
    if proxy:
        env.update({"HTTPS_PROXY": proxy, "https_proxy": proxy,
                    "HTTP_PROXY": proxy, "http_proxy": proxy, "NO_PROXY": "", "no_proxy": ""})
    if subprocess.run([eng, "pull", "-q", image], env=env,
                      stdout=subprocess.DEVNULL).returncode != 0:
        die("could not pull %s" % image)
    out = subprocess.run([eng, "image", "inspect", "--format", "{{.Digest}}", image],
                         capture_output=True, text=True).stdout.strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", out):
        die("could not determine the digest of %s" % image)
    return out


def moat(transports: list, proxy: str) -> list:
    """Bridge lines for the given transports: one request, plus one to the
    defaults endpoint only if the first returns none."""
    body = {"transports": transports}
    for url in (MOAT, MOAT_DEFAULTS):
        cmd = ["curl", "-fsS", "--max-time", "60", "-X", "POST",
               "-A", "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0",
               "-H", "Content-Type: application/vnd.api+json",
               "--data-binary", json.dumps(body), url]
        if proxy:
            cmd[1:1] = ["--proxy", proxy]
        try:
            data = json.loads(subprocess.run(cmd, capture_output=True, check=True,
                                             text=True).stdout)
        except (subprocess.CalledProcessError, ValueError, FileNotFoundError):
            continue
        lines = [l for s in data.get("settings") or []
                 for l in (s.get("bridges") or {}).get("bridge_strings") or []]
        lines = list(dict.fromkeys(l for l in lines if bridgelib.parse_line(l)))
        if lines:
            return lines
    return []


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build(target: str, arch: str, proxy: str, decoys: bool, tor_repo: bool, out: str = OUT,
          sign_key: str = "", image_digest: str = "") -> int:
    try:
        distro, version = target.split(":", 1)
    except ValueError:
        die("--target must look like debian:13, ubuntu:24.04, fedora:43, rocky:9")
    if distro not in IMAGES:
        die("unsupported target %r (supported: %s); install that system online instead"
            % (distro, ", ".join(sorted(IMAGES))))
    family = FAMILY[distro]
    image = IMAGES[distro].format(v=version)
    if image_digest:
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_digest):
            die("--image-digest must look like sha256:<64 hex>")
        image = image.split(":")[0] + "@" + image_digest
    eng = engine()
    if not sign_key:
        die("no SSH key to sign the bundle with (~/.ssh/id_ed25519 etc.); pass --sign-key. "
            "The server only accepts a bundle signed by a key in its authorized_keys.")
    if os.path.islink(out) or os.path.islink(os.path.join(out, "manifest.json")):
        die("%s is a symlink; refusing to replace it" % out)
    if os.path.exists(out) and not os.path.isfile(os.path.join(out, "manifest.json")):
        die("%s exists and is not a bundle; refusing to replace it" % out)
    rng = secrets.SystemRandom()
    pool = DECOYS[family][:]
    rng.shuffle(pool)
    chosen = pool[:rng.randint(10, 24)] if decoys else []

    print("target %s (%s), image %s" % (target, arch, image))
    print("downloads via %s" % (proxy or "DIRECT (no local Tor found: your network sees the "
                                "package names; run Tor or pass --proxy)"))
    work = tempfile.mkdtemp(prefix="bundle-")   # 0700: spare bridges, unsigned files
    script = DEB_SCRIPT if family == "deb" else RPM_SCRIPT
    digest = pull(eng, image, proxy)
    cmd = [eng, "run", "--rm", "--platform", "linux/" + arch, "-v", work + ":/out:Z",
           "-e", "PROXY=" + proxy, "-e", "TORREPO=" + ("1" if tor_repo else "0"),
           "-e", "FPR=" + TOR_KEY_FPR,
           "-e", "NEEDED=" + " ".join(NEEDED[family]),
           # Everything except the Tor Project keyring (absent when the
           # distribution's own tor is used) must be available.
           "-e", "REQUIRED=" + " ".join(p for p in NEEDED[family]
                                        if p != "deb.torproject.org-keyring"),
           "-e", "OPTIONAL=" + " ".join(OPTIONAL[family]),
           "-e", "DECOYS=" + " ".join(chosen)]
    if proxy:
        cmd += ["--network", "host"]
    cmd += [image, "sh", "-c", script]
    if subprocess.run(cmd).returncode != 0:
        shutil.rmtree(work, ignore_errors=True)
        die("package download failed (see messages above)")
    proof = subprocess.run([eng, "run", "--rm", "--network", "none", "--platform", "linux/" + arch,
                            "-v", work + ":/b:ro,Z", image, "sh", "-c",
                            DEB_PROOF if family == "deb" else RPM_PROOF],
                           capture_output=True, text=True)
    if proof.returncode != 0:
        shutil.rmtree(work, ignore_errors=True)
        sys.stderr.write(proof.stdout[-3000:] + proof.stderr[-3000:])
        die("the bundle cannot install its packages on its own in a fresh %s (above)" % target)
    print("checked: a fresh %s with no network installs everything from the bundle" % target)

    top = open(os.path.join(work, "meta", "top.txt")).read().split()
    transports = [t for t, pkgs in (("obfs4", ("lyrebird", "obfs4proxy", "obfs4")),
                                    ("webtunnel", ("lyrebird",)))
                  if any(p in top for p in pkgs)]
    pool_lines = moat(transports, proxy) if transports else []
    if transports and not pool_lines:
        print("warning: could not fetch bridges; bridges = auto will need manual lines")

    files = {}
    for root, _dirs, names in os.walk(work):
        for name in names:
            path = os.path.join(root, name)
            files[os.path.relpath(path, work)] = sha256(path)
    os_id = {"centos": "centos", "rocky": "rocky", "almalinux": "almalinux"}.get(distro, distro)
    manifest = {"format": 1, "id": os_id, "version": version, "family": family,
                "created": int(time.time()),
                "image": image if "@" in image else "%s@%s" % (image, digest),
                "arch": open(os.path.join(work, "meta", "arch")).read().strip(),
                "packages": top, "bridges": pool_lines, "files": files}
    with open(os.path.join(work, "manifest.json"), "w") as fh:
        json.dump(manifest, fh, indent=1, sort_keys=True)
    with open(os.path.join(work, "SHA256SUMS"), "w") as fh:
        for rel, file_digest in sorted(files.items()):
            fh.write("%s  %s\n" % (file_digest, rel))
    sign(os.path.join(work, "manifest.json"), sign_key)
    sign(os.path.join(work, "SHA256SUMS"), sign_key)
    if os.path.exists(out):
        shutil.rmtree(out)
    shutil.move(work, out)
    size = sum(os.path.getsize(os.path.join(r, n)) for r, _d, ns in os.walk(out) for n in ns)
    print("bundle written to %s: %d packages, %d spare bridges, %.0f MB (%d decoys discarded)"
          % (out, len(os.listdir(os.path.join(out, "pkgs"))) - 1, len(pool_lines),
             size / 1e6, len(chosen)))
    print("copy this whole directory to the server and run: sudo ./install.sh")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", required=True, help="distro:version of the server, e.g. debian:13")
    ap.add_argument("--arch", default="amd64", choices=("amd64", "arm64"),
                    help="server CPU architecture (default amd64)")
    ap.add_argument("--proxy", default=None,
                    help="SOCKS proxy for downloads (default: local Tor on 9050/9150 if running)")
    ap.add_argument("--direct", action="store_true", help="download without any proxy")
    ap.add_argument("--no-decoys", action="store_true", help="skip decoy downloads")
    ap.add_argument("--no-tor-repo", action="store_true",
                    help="Debian/Ubuntu: use the distribution's tor, not deb.torproject.org")
    ap.add_argument("--out", default=OUT, help="output directory (default: ./bundle)")
    ap.add_argument("--image-digest", default="",
                    help="pin the container image to this digest (sha256:...) instead of "
                         "the tag's current image")
    ap.add_argument("--sign-key", default=default_sign_key(),
                    help="SSH key to sign with; its public key must be in the server's "
                         "authorized_keys (default: ~/.ssh/id_ed25519, id_ecdsa or id_rsa)")
    args = ap.parse_args(argv)
    proxy = "" if args.direct else (args.proxy if args.proxy is not None else local_tor_proxy())
    if args.proxy and not args.proxy.startswith("socks5h://"):
        die("--proxy must be socks5h://HOST:PORT (DNS through the proxy)")
    return build(args.target, args.arch, proxy, not args.no_decoys, not args.no_tor_repo,
                 os.path.abspath(args.out), args.sign_key, args.image_digest)


if __name__ == "__main__":
    sys.exit(main())
