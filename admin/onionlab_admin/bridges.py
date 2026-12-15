"""Tor bridges for the service's tor instance (stealth, not censorship).

Why a *server* would use bridges: without them the hosting provider (and
anyone watching its network) sees this machine connect to publicly listed
Tor relays. With obfs4 (random-looking bytes) or webtunnel (looks like HTTPS
to a web server) the provider cannot easily tell Tor is in use at all.
Bridges then act as the service's entry guards.

Modes ([tor] bridges in onionlab.ini):
  none    connect to the Tor network directly (default)
  auto    ask the Tor Project's bridge service (the "Moat" API that Tor
          Browser's Connection Assist uses) for obfs4/webtunnel bridges, test
          them, keep the working ones. Costs one HTTPS request from this
          server to bridges.torproject.org; on Debian/Ubuntu the Tor package
          repository is torproject.org too. For maximum stealth obtain
          bridges out-of-band and use 'manual' with [host] tor_repo = no.
  manual  use the lines in [tor] bridge_lines (one per line)

snowflake and meek are left out on purpose: they are brokered through
third-party CDNs and designed for censored *clients*, not long-running
servers.
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import re
import socket
import ssl
import time
import urllib.parse
import urllib.request

from .common import Fatal, ok, warn, which

MOAT_SETTINGS = "https://bridges.torproject.org/moat/circumvention/settings"
MOAT_DEFAULTS = "https://bridges.torproject.org/moat/circumvention/defaults"
TRANSPORTS = ("obfs4", "webtunnel")
MAX_BRIDGES = 4

# A bridge line goes into torrc, so it must be exactly one safe line:
# "<transport> <ip>:<port> <40-hex fingerprint> key=value ..."
_LINE_RE = re.compile(
    r"^(obfs4|webtunnel) (\d{1,3}(?:\.\d{1,3}){3}|\[[0-9A-Fa-f:.]+\]):(\d{1,5})"
    r" ([0-9A-F]{40})((?: [A-Za-z0-9_-]+=[^\s=]+)*)$")


def parse_line(line: str):
    """Return (transport, host, port, fingerprint, params) or None if unsafe/invalid."""
    line = line.strip()
    if line.lower().startswith("bridge "):
        line = line[7:].strip()
    if len(line) > 1000 or any(ord(c) < 0x20 or ord(c) == 0x7F for c in line):
        return None
    match = _LINE_RE.match(line)
    if not match:
        return None
    transport, host, port, fpr, rest = match.groups()
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None
    if not 1 <= int(port) <= 65535:
        return None
    params = dict(p.split("=", 1) for p in rest.split())
    if transport == "obfs4" and "cert" not in params:
        return None
    if transport == "webtunnel" and not params.get("url", "").startswith("https://"):
        return None
    return transport, host.strip("[]"), int(port), fpr, params


def pt_binary() -> tuple:
    """(path, supported transports) of an installed pluggable-transport client."""
    path = which("lyrebird")
    if path:
        return path, ("obfs4", "webtunnel")
    path = which("obfs4proxy")
    if path:
        return path, ("obfs4",)
    return None, ()


def _moat(url: str, body: dict) -> dict:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/vnd.api+json",
                                          "User-Agent": "onionlab"})
    with urllib.request.urlopen(req, timeout=30) as resp:  # TLS verified by default
        return json.loads(resp.read(1024 * 1024).decode())


def _bridge_strings(data: dict) -> list:
    out = []
    for setting in data.get("settings") or []:
        bridges = setting.get("bridges") or {}
        out.extend(bridges.get("bridge_strings") or [])
    return out


def fetch(transports) -> list:
    """Bridge lines from the Tor Project's bridge service (country-specific
    if it detects censorship here, otherwise its general defaults). Asks for
    all transports together and then for each one alone, so every type this
    host can use is represented; duplicates are dropped."""
    transports = list(transports)
    out, errors = [], []
    for body in [{"transports": transports}] + [{"transports": [t]} for t in transports]:
        try:
            data = _moat(MOAT_SETTINGS, body)
            if data.get("errors"):
                err = data["errors"][0]
                errors.append(str(err.get("detail") or err.get("code")))
                continue
            lines = _bridge_strings(data) or _bridge_strings(_moat(MOAT_DEFAULTS, body))
        except (OSError, ValueError) as exc:
            errors.append(str(exc))
            continue
        out.extend(l for l in lines if l not in out)
    if not out:
        raise Fatal("could not get bridges from bridges.torproject.org: %s"
                    % ("; ".join(errors) or "no bridges returned"))
    return out


def key(line: str) -> str:
    """Identity of a bridge line (transport, address, port) for bad-lists."""
    parsed = parse_line(line)
    return "%s %s:%d" % parsed[:3] if parsed else line.strip()


def works(parsed, timeout: float = 10.0) -> bool:
    return latency(parsed, timeout) is not None


def latency(parsed, timeout: float = 10.0):
    """Seconds to reach the bridge, or None. obfs4: the port accepts TCP.
    webtunnel: its web server presents a valid TLS certificate (expired
    certificates are a common failure)."""
    transport, host, port, _fpr, params = parsed
    start = time.monotonic()
    try:
        if transport == "webtunnel":
            url = urllib.parse.urlparse(params["url"])
            ctx = ssl.create_default_context()
            with socket.create_connection((url.hostname, url.port or 443), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=url.hostname):
                    return time.monotonic() - start
        with socket.create_connection((host, port), timeout=timeout):
            return time.monotonic() - start
    except (OSError, ssl.SSLError, ValueError):
        return None


def _normalize(line: str) -> str:
    line = line.strip()
    return line[7:].strip() if line.lower().startswith("bridge ") else line


def select(mode: str, manual_lines: list, exclude=(), pool=None) -> list:
    """Return validated, working bridge lines for ``mode`` (may raise Fatal).

    Every candidate is probed in parallel; the fastest are kept, spread over
    as many transport types as are available so one blocked transport does
    not take all bridges down. Bridges in ``exclude`` (keys from ``key``,
    e.g. ones tor could not bootstrap through) are never used again.
    ``pool``: in auto mode, candidates from the offline bundle; then nothing
    is fetched from this server."""
    binary, supported = pt_binary()
    if not binary:
        raise Fatal("bridges need a pluggable-transport client (lyrebird or obfs4proxy), and none "
                    "is installed or packaged for this system")
    exclude = set(exclude)
    if mode == "auto":
        candidates = pool if pool is not None else fetch(supported)
    else:
        candidates = manual_lines
    parsed, rejected, skipped = [], 0, 0
    for line in candidates:
        p = parse_line(line)
        if p is None or p[0] not in supported:
            rejected += 1
        elif key(line) in exclude:
            skipped += 1
        else:
            parsed.append((_normalize(line), p))
    if rejected:
        warn("%d bridge line(s) were invalid or need an unavailable transport; skipped" % rejected)
    if skipped:
        warn("%d bridge(s) skipped: tor could not bootstrap through them before" % skipped)
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        delays = list(pool.map(lambda item: latency(item[1]), parsed))
    alive = []
    for (line, p), delay in zip(parsed, delays):
        if delay is None:
            warn("bridge %s:%d (%s) did not answer; skipped" % (p[1], p[2], p[0]))
        else:
            alive.append((delay, p[0], line))
    alive.sort()
    # Round-robin over transports, fastest first within each.
    by_type = {}
    for delay, transport, line in alive:
        by_type.setdefault(transport, []).append(line)
    usable = []
    while len(usable) < MAX_BRIDGES and any(by_type.values()):
        for transport in sorted(by_type, key=lambda t: alive[[a[1] for a in alive].index(t)][0]):
            if by_type[transport] and len(usable) < MAX_BRIDGES:
                usable.append(by_type[transport].pop(0))
    if not usable:
        if pool is not None:
            raise Fatal("none of the offline bundle's bridges work any more: rebuild the bundle "
                        "on your computer (python3 wizard.py bundle) for fresh ones, or set "
                        "[tor] bridge_lines")
        raise Fatal("no working bridges (%s mode)" % mode)
    ok("using %d bridge(s): %s" % (len(usable), ", ".join(sorted({l.split()[0] for l in usable}))))
    return usable


def torrc_lines(lines: list) -> list:
    binary, supported = pt_binary()
    if not lines:
        return []
    return (["", "# Bridges: hide Tor use from the hosting network (see onionlab.ini [tor] bridges)",
             "UseBridges 1",
             "ClientTransportPlugin %s exec %s" % (",".join(supported), binary)]
            + ["Bridge " + line for line in lines])

