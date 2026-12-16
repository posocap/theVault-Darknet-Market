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

import ipaddress
import json
import re
import secrets
import time
import urllib.parse
import urllib.request

# Never an ambient proxy from the environment.
_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

from .common import Fatal, ok, warn, which

MOAT_SETTINGS = "https://bridges.torproject.org/moat/circumvention/settings"
MOAT_DEFAULTS = "https://bridges.torproject.org/moat/circumvention/defaults"
TRANSPORTS = ("obfs4", "webtunnel")
MAX_BRIDGES = 4
_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
                          r"[a-zA-Z]{2,63}$")
KNOWN_PARAMS = {"obfs4": {"cert", "iat-mode"},
                "webtunnel": {"url", "ver", "servername", "utls"}}
# Never identify onionlab on the wire (Tor Browser's user agent).
GENERIC_UA = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"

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
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None
    if not 1 <= int(port) <= 65535:
        return None
    pairs = [p.split("=", 1) for p in rest.split()]
    params = dict(pairs)
    if len(params) != len(pairs) or not set(params) <= KNOWN_PARAMS[transport]:
        return None                       # duplicate or unknown parameter
    if transport == "obfs4":
        # The address is where tor connects: never loopback, LAN or metadata.
        if "cert" not in params or not address.is_global:
            return None
    else:
        # webtunnel's address is a placeholder; the real endpoint is its URL.
        url = urllib.parse.urlsplit(params.get("url", ""))
        if url.scheme != "https" or not url.hostname or "@" in url.netloc:
            return None
        try:
            url.port
        except ValueError:
            return None
        for name in (url.hostname, params.get("servername")):
            if name is None:
                continue
            try:
                if not ipaddress.ip_address(name).is_global:
                    return None
            except ValueError:
                if not _HOSTNAME_RE.match(name) or name.endswith((".local", ".internal",
                                                                  ".localhost", ".onion")):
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
                                          "User-Agent": GENERIC_UA})
    with _NO_PROXY_OPENER.open(req, timeout=30) as resp:  # TLS verified by default
        return json.loads(resp.read(1024 * 1024).decode())


def _bridge_strings(data: dict) -> list:
    out = []
    for setting in data.get("settings") or []:
        bridges = setting.get("bridges") or {}
        out.extend(bridges.get("bridge_strings") or [])
    return out


def fetch(transports) -> list:
    """Bridge lines from the Tor Project's bridge service (country-specific
    if it detects censorship here, otherwise its general defaults): one
    request, plus one to the defaults endpoint only if the first has none.
    Used only without an offline bundle (which carries spare bridges)."""
    body = {"transports": list(transports)}
    try:
        data = _moat(MOAT_SETTINGS, body)
        if data.get("errors"):
            err = data["errors"][0]
            raise Fatal("bridges.torproject.org: %s" % (err.get("detail") or err.get("code")))
        lines = _bridge_strings(data) or _bridge_strings(_moat(MOAT_DEFAULTS, body))
    except (OSError, ValueError) as exc:
        raise Fatal("could not get bridges from bridges.torproject.org: %s" % exc)
    if not lines:
        raise Fatal("bridges.torproject.org returned no bridges")
    return lines


def key(line: str) -> str:
    """Identity of a bridge line for bad-lists: transport and address
    (for webtunnel, its URL host: the address is only a placeholder)."""
    parsed = parse_line(line)
    if not parsed:
        return line.strip()
    if parsed[0] == "webtunnel":
        return "webtunnel %s" % urllib.parse.urlsplit(parsed[4]["url"]).hostname
    return "%s %s:%d" % parsed[:3]


def _normalize(line: str) -> str:
    line = line.strip()
    return line[7:].strip() if line.lower().startswith("bridge ") else line


BAD_FOR = 14 * 86400      # a failed bridge may be retried after two weeks


def bad_keys(state: dict) -> list:
    """Keys of bridges marked bad within BAD_FOR (older marks expire; the
    old plain-list format counts as just marked)."""
    now = time.time()
    keys = []
    for entry in state.get("bad_bridges", []):
        if isinstance(entry, list) and len(entry) == 2:
            if now - entry[1] < BAD_FOR:
                keys.append(entry[0])
        elif isinstance(entry, str):
            keys.append(entry)
    return keys


def mark_bad(state: dict, lines: list) -> None:
    """Remember bridges tor could not bootstrap through (newest 200 kept)."""
    now = time.time()
    new = {key(l) for l in lines}
    kept = [e for e in state.get("bad_bridges", [])
            if isinstance(e, list) and len(e) == 2 and e[0] not in new and now - e[1] < BAD_FOR]
    state["bad_bridges"] = (kept + [[k, now] for k in sorted(new)])[-200:]


def select(mode: str, manual_lines: list, exclude=(), pool=None) -> list:
    """Return validated, working bridge lines for ``mode`` (may raise Fatal).

    Bridges in ``exclude`` (keys from ``key``,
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
    parsed, rejected, skipped, seen = [], 0, 0, set()
    for line in candidates:
        p = parse_line(line)
        if p is None or p[0] not in supported:
            rejected += 1
        elif key(line) in exclude:
            skipped += 1
        elif key(line) not in seen:          # duplicates would only waste slots
            seen.add(key(line))
            parsed.append((_normalize(line), p))
    if rejected:
        warn("%d bridge line(s) were invalid or need an unavailable transport; skipped" % rejected)
    if skipped:
        warn("%d bridge(s) skipped: tor could not bootstrap through them before" % skipped)
    # No probing: test connections from this server to every candidate
    # would show the provider a burst of connections to bridge addresses.
    # Tor itself tries the chosen few; ones it cannot bootstrap through are
    # replaced (install's bootstrap watch, the watchdog). Random choice,
    # spread over as many transport types as are available.
    rng = secrets.SystemRandom()
    rng.shuffle(parsed)
    by_type = {}
    for line, p in parsed:
        by_type.setdefault(p[0], []).append(line)
    order = list(by_type)
    rng.shuffle(order)
    usable = []
    while len(usable) < MAX_BRIDGES and any(by_type.values()):
        for transport in order:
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

