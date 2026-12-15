#!/usr/bin/env python3
"""onionlab diagnostics hidden service.

Stdlib-only HTTP service fronted by a Tor v3 onion service. Endpoints:

  /          human-readable dashboard (tor browser)
  /healthz   liveness probe, plain text
  /diag      machine-readable JSON diagnostics (headless friendly)
  /selftest  round-trip: fetches /healthz through the local SocksPort
"""

import hmac
import json
import os
import platform
import shutil
import socket
import struct
import subprocess
import sys
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "0.1.0"
APP_PORT = int(os.environ.get("ONIONLAB_PORT", "8085"))
SOCKS_PORT = int(os.environ.get("ONIONLAB_SOCKS_PORT", "9050"))
CONTROL_PORT = int(os.environ.get("ONIONLAB_CONTROL_PORT", "9051"))
HS_DIR = os.environ.get("ONIONLAB_HS_DIR", "/var/lib/tor/onionlab")
API_TOKEN = os.environ.get("ONIONLAB_TOKEN", "").strip()
COOKIE_CANDIDATES = (
    "/var/lib/tor/control.authcookie",
    "/run/tor/control.authcookie",
)
# Primary source is tor's own file; the installer may have placed a copy in
# /etc/onionlab/ for filesystems/distros where the app cannot traverse the
# tor data directory.
ADDR_CANDIDATES = (
    os.path.join(HS_DIR, "hostname"),
    "/etc/onionlab/onion.address",
)
START_TIME = time.time()


# ------------------------------------------------------------------ tor -----

def onion_address():
    for path in ADDR_CANDIDATES:
        try:
            with open(path, encoding="utf-8") as fh:
                addr = fh.read().strip()
                if addr:
                    return addr
        except OSError:
            continue
    return None


def tor_version():
    try:
        out = subprocess.run(
            ["tor", "--version"], capture_output=True, text=True, timeout=10
        )
        return (out.stdout.strip().splitlines() or [""])[0] or None
    except Exception:
        return None


def control_getinfo(*keys):
    """Query tor's control port with cookie auth; return {key: value}."""
    cookie = None
    for path in COOKIE_CANDIDATES:
        try:
            with open(path, "rb") as fh:
                cookie = fh.read().hex()
            break
        except OSError:
            continue
    if cookie is None:
        raise RuntimeError("control port cookie file not found")

    result = {}
    with socket.create_connection(("127.0.0.1", CONTROL_PORT), timeout=5) as sock:
        sock.settimeout(5)
        stream = sock.makefile("rwb")
        stream.write(("AUTHENTICATE %s\r\n" % cookie).encode())
        stream.flush()
        line = stream.readline().decode(errors="replace")
        if not line.startswith("250"):
            raise RuntimeError("control auth failed: %s" % line.strip())
        for key in keys:
            stream.write(("GETINFO %s\r\n" % key).encode())
            stream.flush()
            while True:  # multi-line replies: 250-... data lines, 250 ... final
                line = stream.readline().decode(errors="replace")
                if not line:
                    raise RuntimeError("empty control reply")
                if line.startswith("250 "):
                    result.setdefault(key, line[4:].rstrip("\r\n").split("=", 1)[-1])
                    break
                if line.startswith("250-"):
                    payload = line[4:].rstrip("\r\n")
                    if payload.startswith(key + "="):
                        result[key] = payload.split("=", 1)[-1]
                elif line[0] == "5":
                    raise RuntimeError("control error: %s" % line.strip())
    return result


def tor_status():
    status = {"process": tor_version()}
    try:
        info = control_getinfo(
            "status/bootstrap-phase",
            "status/circuit-established",
            "version",
        )
        status["bootstrap_phase"] = info.get("status/bootstrap-phase")
        status["circuit_established"] = info.get("status/circuit-established")
        status["version"] = info.get("version")
    except Exception as exc:
        status["control_error"] = str(exc)
    return status


# --------------------------------------------------------------- system -----

def system_status():
    mem = {}
    try:
        with open("/proc/meminfo", encoding="utf-8") as fh:
            for line in fh:
                key, _, rest = line.partition(":")
                fields = rest.split()
                if fields:
                    mem[key.strip()] = int(fields[0])
    except OSError:
        pass
    disk = shutil.disk_usage("/")
    return {
        "hostname": platform.node() or None,
        "kernel": platform.release(),
        "python": platform.python_version(),
        "loadavg": [round(x, 2) for x in os.getloadavg()],
        "memory_mb": {
            "total": round(mem.get("MemTotal", 0) / 1024),
            "available": round(mem.get("MemAvailable", 0) / 1024),
        },
        "disk_root_gb": {"total": round(disk.total / 2**30, 1),
                         "free": round(disk.free / 2**30, 1)},
    }


def diagnostics():
    return {
        "service": "onionlab",
        "version": VERSION,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "uptime_seconds": round(time.time() - START_TIME, 1),
        "onion_address": onion_address(),
        "tor": tor_status(),
        "system": system_status(),
    }


# --------------------------------------------------------------- socks5 -----

def socks_get(host, port, target, timeout=45):
    """Minimal SOCKS5 client: fetch target (host:port) over a local proxy."""
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")
        if sock.recv(2) != b"\x05\x00":
            raise RuntimeError("socks5 handshake failed")
        thost, tport = target.rsplit(":", 1)
        taddr = thost.encode()
        sock.sendall(
            b"\x05\x01\x00\x03"
            + bytes([len(taddr)]) + taddr + struct.pack(">H", int(tport))
        )
        reply = sock.recv(4)
        if len(reply) < 4 or reply[1] != 0:
            raise RuntimeError("socks5 connect refused (0x%s)" % reply.hex())
        if reply[3] == 1:
            sock.recv(4 + 2)
        elif reply[3] == 3:
            sock.recv(sock.recv(1)[0] + 2)
        elif reply[3] == 4:
            sock.recv(16 + 2)
        sock.sendall(
            ("GET /healthz HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % target).encode()
        )
        chunks = []
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)


def selftest():
    addr = onion_address()
    if not addr:
        return {"ok": False, "error": "onion address not available yet"}
    started = time.time()
    try:
        resp = socks_get("127.0.0.1", SOCKS_PORT, "%s:80" % addr)
    except Exception as exc:
        return {"ok": False, "error": str(exc), "latency_seconds": round(time.time() - started, 3)}
    first_line = resp.split(b"\r\n", 1)[0].decode(errors="replace")
    return {
        "ok": first_line.startswith("HTTP/1.") and " 200" in first_line,
        "status_line": first_line,
        "latency_seconds": round(time.time() - started, 3),
    }


# ------------------------------------------------------------------ http ----

DASHBOARD = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>onionlab</title>
<style>
  body { background: #111; color: #cfcfcf; font: 14px/1.6 monospace;
         max-width: 52rem; margin: 2rem auto; padding: 0 1rem; }
  h1 { color: #7d5ba6; font-weight: normal; }
  pre { background: #1a1a1a; border: 1px solid #333; padding: 1rem;
        overflow-x: auto; white-space: pre-wrap; }
</style></head><body>
<h1>onionlab test hidden service</h1>
<p>Live diagnostics (refreshed every 10s):</p>
<pre id="diag">loading...</pre>
<script>
  async function refresh() {
    try {
      const r = await fetch('/diag' + location.search);
      document.getElementById('diag').textContent = JSON.stringify(await r.json(), null, 2);
    } catch (e) {
      document.getElementById('diag').textContent = 'fetch failed: ' + e;
    }
  }
  refresh();
  setInterval(refresh, 10000);
</script>
</body></html>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "onionlab/" + VERSION
    sys_version = ""

    def _send(self, body, status=200, ctype="text/plain; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Robots-Tag", "noindex, nofollow")
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self):
        """Optional bearer/CSRF-free token gate for /diag and /selftest."""
        if not API_TOKEN:
            return True
        supplied = ""
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            supplied = auth[len("Bearer "):]
        else:
            query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            supplied = query.get("token", [""])[0]
        return hmac.compare_digest(supplied, API_TOKEN)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/healthz":
            # Always open: liveness probe needs to work unauthenticated.
            self._send("ok\n")
        elif path == "/diag":
            if not self._authorized():
                self._send("unauthorized\n", status=401)
                return
            self._send(json.dumps(diagnostics(), indent=2), ctype="application/json")
        elif path == "/selftest":
            if not self._authorized():
                self._send("unauthorized\n", status=401)
                return
            result = selftest()
            self._send(json.dumps(result, indent=2), ctype="application/json",
                       status=200 if result.get("ok") else 503)
        elif path in ("/", "/index.html"):
            self._send(DASHBOARD, ctype="text/html; charset=utf-8")
        else:
            self._send("not found\n", status=404)

    def log_message(self, fmt, *args):
        pass  # quiet by default; errors still surface below

    def log_error(self, fmt, *args):
        sys.stderr.write("onionlab: %s\n" % (fmt % args))
        sys.stderr.flush()


def main():
    server = ThreadingHTTPServer(("127.0.0.1", APP_PORT), Handler)
    print("onionlab %s listening on 127.0.0.1:%d" % (VERSION, APP_PORT), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
