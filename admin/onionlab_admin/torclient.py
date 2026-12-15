"""A short-lived Tor client so package updates never touch the clearnet.

The onion service's tor instance has no SOCKS port (mixing client traffic
into an onion-service instance helps traffic-correlation attacks), so updates
use a second tor process: its own data directory (persistent, so its guards
and consensus are kept between runs, which avoids fingerprintable fresh
bootstraps), the same bridges as the service, SOCKS and HTTP-tunnel ports on
loopback only, run as the unprivileged tor user, and stopped afterwards.
If it cannot bootstrap, the update is skipped: there is no direct fallback.
"""

from __future__ import annotations

import contextlib
import os
import queue
import socket
import subprocess
import threading
import time

from .common import TOR_DATA_DIR, TOR_USER, Fatal, ensure_dir, info
from . import bridges as bridgelib

UPDATE_DATA_DIR = TOR_DATA_DIR + "/update-client"
BOOTSTRAP_TIMEOUT = 600


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def command(tor_bin: str, socks: int, http: int, bridge_lines: list) -> list:
    cmd = [tor_bin, "--defaults-torrc", "/dev/null", "--ignore-missing-torrc",
           "-f", "/nonexistent", "--DataDirectory", UPDATE_DATA_DIR,
           "--SocksPort", "127.0.0.1:%d" % socks, "--HTTPTunnelPort", "127.0.0.1:%d" % http,
           "--ControlPort", "0", "--ClientOnly", "1", "--AvoidDiskWrites", "1",
           "--SafeLogging", "1", "--Log", "notice stdout", "--RunAsDaemon", "0"]
    if bridge_lines:
        binary, supported = bridgelib.pt_binary()
        if binary:
            cmd += ["--UseBridges", "1", "--ClientTransportPlugin",
                    "%s exec %s" % (",".join(supported), binary)]
            for line in bridge_lines:
                cmd += ["--Bridge", line]
    return cmd


@contextlib.contextmanager
def tor_proxy(tor_bin: str, bridge_lines: list):
    """Yield (socks_url, http_url) once the client has bootstrapped."""
    ensure_dir(TOR_DATA_DIR, 0o700, TOR_USER)
    ensure_dir(UPDATE_DATA_DIR, 0o700, TOR_USER)
    socks, http = _free_port(), _free_port()
    proc = subprocess.Popen(command(tor_bin, socks, http, bridge_lines),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            user=TOR_USER, extra_groups=[], cwd="/", text=True,
                            env={"PATH": os.environ.get("PATH", "/usr/sbin:/usr/bin")})
    lines = queue.Queue()

    def pump():   # keeps reading for tor's whole life so its pipe never fills
        for line in proc.stdout:
            lines.put(line)
        lines.put(None)

    threading.Thread(target=pump, daemon=True).start()
    try:
        deadline = time.monotonic() + BOOTSTRAP_TIMEOUT
        last = ""
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise Fatal("update tor client did not bootstrap within %d s (last: %s)"
                            % (BOOTSTRAP_TIMEOUT, last))
            try:
                line = lines.get(timeout=min(remaining, 5))
            except queue.Empty:
                continue
            if line is None:
                raise Fatal("update tor client exited: %s" % last)
            last = line.strip()[-200:]
            if "Bootstrapped 100%" in line:
                break
        info("update tor client ready; package downloads go through Tor")
        yield ("socks5h://127.0.0.1:%d" % socks, "http://127.0.0.1:%d" % http)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
