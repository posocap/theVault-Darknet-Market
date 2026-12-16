#!/usr/bin/env python3
"""Generate a vanity onion address on your own computer.

    python3 vanity.py vault                  (or: python3 wizard.py vanity vault)
    python3 vanity.py vault --out ./identity

Runs mkp224o (github.com/cathugger/mkp224o) in a disposable container, so
no compiler is needed here and nothing runs on the server. The pinned
release is downloaded through your local Tor when it is running (9050/9150
or --proxy) and must match the SHA-256 below (the release is also signed by
its author, key 5ADE4BE94F65E3C9BCBDD7D89BADDA2DAF6F01A8). Keys are written
to a private directory (mode 0700); install one with:

    sudo ./install.sh --identity identity/<address>.onion/
    sudo onionlab identity import identity/<address>.onion/     (installed server)

Each extra character takes about 32 times longer. On a typical CPU: 1-5
characters take seconds, 6 minutes, 7 about an hour, 8 about a day or more.
Generate it here, never on the server: the CPU load would stand out and the
key would be exposed on a machine you do not control.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from bundle import die, engine, local_tor_proxy, pull  # noqa: E402

VERSION = "1.7.0"
URL = ("https://github.com/cathugger/mkp224o/releases/download/v%s/mkp224o-%s-src.tar.gz"
       % (VERSION, VERSION))
SHA256 = "e38465ea893c6032ddfd7c133cbbf0de2eeaf1c428ca563fac5e85aeb609c929"
IMAGE = "docker.io/library/debian:13"

SCRIPT = r"""
set -eu
export DEBIAN_FRONTEND=noninteractive
APT="apt-get -q -o Acquire::Retries=5"
[ -n "$PROXY" ] && APT="$APT -o Acquire::http::Proxy=$PROXY -o Acquire::https::Proxy=$PROXY"
$APT update >/dev/null
$APT install -y --no-install-recommends build-essential libsodium-dev autoconf >/dev/null
mkdir -p /build && cd /build && tar xzf /src/mkp224o.tar.gz
cd mkp224o-*
[ -x ./configure ] || ./autogen.sh >/dev/null
./configure --enable-amd64-51-30k >/dev/null 2>&1 || ./configure >/dev/null
make -j"$(nproc)" >/dev/null
# The generator and its library go to /bin2; the key is made later in a
# separate container with no network at all.
cp mkp224o /bin2/
found=no
for lib in /usr/lib/*/libsodium.so.*; do [ -f "$lib" ] && cp -L "$lib" /bin2/ && found=yes; done
[ "$found" = yes ] || { echo "libsodium not found in the build container" >&2; exit 1; }
"""

GENERATE = r"""
set -eu
echo "generating (Ctrl+C to stop)..."
LD_LIBRARY_PATH=/bin2 /bin2/mkp224o -n "$COUNT" -d /out ${THREADS:+-t "$THREADS"} -s "$PREFIX"
"""


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("prefix", help="the address must start with this (letters a-z, digits 2-7)")
    ap.add_argument("--count", type=int, default=1, help="how many keys to find (default 1)")
    ap.add_argument("--out", default=os.path.join(HERE, "identity"),
                    help="where to write the keys (default ./identity)")
    ap.add_argument("--threads", type=int, default=0, help="CPU threads (default: all)")
    ap.add_argument("--proxy", default=None, help="SOCKS proxy (default: local Tor if running)")
    ap.add_argument("--direct", action="store_true", help="download without any proxy")
    args = ap.parse_args(argv)

    prefix = args.prefix.lower()
    if not re.fullmatch(r"[a-z2-7]{1,16}", prefix):
        die("an onion address uses only a-z and 2-7 (no 0, 1, 8, 9)")
    if len(prefix) >= 8:
        print("warning: %d characters can take days to weeks on one computer" % len(prefix))
    proxy = "" if args.direct else (args.proxy if args.proxy is not None else local_tor_proxy())
    if proxy and not proxy.startswith("socks5h://"):
        die("--proxy must be socks5h://HOST:PORT (DNS through the proxy)")
    if not proxy and not args.direct:
        die("no local Tor found (9050/9150): start Tor, pass --proxy, or accept a direct "
            "download with --direct")
    print("downloads via %s" % (proxy or "DIRECT"))
    eng = engine()

    work = tempfile.mkdtemp(prefix="vanity-")
    try:
        src = os.path.join(work, "mkp224o.tar.gz")
        cmd = ["curl", "-fsSL", "--max-time", "300", "-o", src, URL]
        if proxy:
            cmd[1:1] = ["--proxy", proxy]
        if subprocess.run(cmd).returncode != 0:
            die("could not download mkp224o")
        h = hashlib.sha256()
        with open(src, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        if h.hexdigest() != SHA256:
            die("mkp224o download does not match the pinned SHA-256: refusing to use it")
        out = os.path.abspath(args.out)
        os.makedirs(out, 0o700, exist_ok=True)
        os.chmod(out, 0o700)
        digest = pull(eng, IMAGE, proxy)              # also pulled through Tor
        image = "%s@%s" % (IMAGE.split(":")[0], digest)
        bin2 = os.path.join(work, "bin")
        os.makedirs(bin2)
        build = [eng, "run", "--rm", "-v", work + ":/src:ro,Z", "-v", bin2 + ":/bin2:Z",
                 "-e", "PROXY=" + proxy]
        if proxy:
            build += ["--network", "host"]        # to reach the local Tor port
        if subprocess.run(build + [image, "sh", "-c", SCRIPT]).returncode != 0:
            die("building mkp224o failed (see messages above)")
        gen = [eng, "run", "--rm", "--network", "none", "-v", bin2 + ":/bin2:ro,Z",
               "-v", out + ":/out:Z", "-e", "PREFIX=" + prefix,
               "-e", "COUNT=%d" % max(1, args.count),
               "-e", "THREADS=" + (str(args.threads) if args.threads > 0 else ""),
               image, "sh", "-c", GENERATE]
        if subprocess.run(gen).returncode != 0:
            die("mkp224o failed (see messages above)")
    finally:
        shutil.rmtree(work, ignore_errors=True)

    found = sorted(d for d in os.listdir(out) if d.endswith(".onion") and d.startswith(prefix))
    for name in found:
        os.chmod(os.path.join(out, name), 0o700)
    if not found:
        die("no key was written")
    print("\nfound: %s" % ", ".join(found))
    print("Keep these directories private and backed up offline: each one IS the address.")
    shown = os.path.join(os.path.relpath(out, HERE) if out.startswith(HERE + os.sep) else out,
                         found[0])
    print("Install one with:  sudo ./install.sh --identity %s/" % shown)
    return 0


if __name__ == "__main__":
    sys.exit(main())
