"""A short-lived Tor client so package updates never touch the clearnet.

The onion service's tor instance has no SOCKS port (mixing client traffic
into an onion-service instance helps traffic-correlation attacks), so updates
use a second tor process, kept apart from the service:

* its own system account and directory (UPDATE_USER, UPDATE_DIR): it cannot
  read the onion service's keys, and the service's tor cannot read its state;
* its configuration (including bridge lines) in a 0600 file, never on a
  command line where other local users could read it;
* on systemd it runs as a separate transient unit, so the update service
  itself can be confined to localhost (IPAddressDeny=any): a package tool
  that ignored the proxy settings would fail instead of connecting directly;
* tor picks its own loopback ports (no race), which are read back over a
  private control socket; an nftables rule lets only root and apt's
  download user connect to them (the web app or other users cannot);
* persistent data (guards, consensus) between runs, so it does not
  bootstrap from scratch every day;
* if it cannot bootstrap, or the restriction cannot be put in place, the
  update is skipped: there is never a direct fallback.
"""

from __future__ import annotations

import contextlib
import os
import pwd
import socket
import subprocess
import time

from . import bridges as bridgelib
from .common import (UPDATE_DIR, UPDATE_USER, Fatal, ensure_dir, info, restorecon, run,
                     selinux_enabled, warn, which, write_file)
from .torctl import ControlError, TorControl

DATA_DIR = UPDATE_DIR + "/data"
TORRC = UPDATE_DIR + "/torrc"
CONTROL = UPDATE_DIR + "/control"
COOKIE = UPDATE_DIR + "/control.cookie"
STUCK_MARK = UPDATE_DIR + "/stuck"     # an update client could not be stopped
UNIT = "onionlab-update-tor"
GUARD_TABLE = "onionlab_update_guard"
BOOTSTRAP_TIMEOUT = 600


class BootstrapFailed(Fatal):
    """The update client could not connect. ``bridge_fault`` is True only
    when tor ran but could not get through (the bridges are to blame), not
    when tor itself failed to start here."""

    def __init__(self, message: str, bridge_fault: bool = False):
        super().__init__(message)
        self.bridge_fault = bridge_fault


# Set when an update tor client could not be stopped: its ports stay
# guarded, and no other client may start (starting one re-writes the guard,
# which would expose the live one). Also recorded on disk (STUCK_MARK), so a
# later run first stops the old client and confirms it is gone.
_STUCK = False


def torrc_text(bridge_lines: list, socks: int = 0, http: int = 0) -> str:
    lines = ["# Update-only tor client (do not edit)",
             "DataDirectory " + DATA_DIR,
             "SocksPort 127.0.0.1:%s" % (socks or "auto"),
             "HTTPTunnelPort 127.0.0.1:%s" % (http or "auto"),
             "ControlPort 0",
             "ControlSocket " + CONTROL,
             "CookieAuthentication 1",
             "CookieAuthFile " + COOKIE,
             "ClientOnly 1",
             "AvoidDiskWrites 1",
             "SafeLogging 1",
             "Log notice stdout",
             "RunAsDaemon 0"]
    if bridge_lines:
        if not bridgelib.pt_binary()[0]:
            # Never fall back to a direct (bridge-less) connection.
            raise Fatal("bridges are configured but no pluggable-transport client (lyrebird or "
                        "obfs4proxy) is installed; not updating")
        lines += bridgelib.torrc_lines(bridge_lines)
    return "\n".join(lines) + "\n"


def _allowed_uids() -> list:
    uids = [0]
    try:
        uids.append(pwd.getpwnam("_apt").pw_uid)   # apt's download methods
    except KeyError:
        pass
    return uids


def guard_ports(ports: list) -> None:
    """Only root (and apt's download user) may use the update proxy."""
    if _STUCK or os.path.lexists(STUCK_MARK):
        raise Fatal("a previous update tor client could not be stopped; not starting another "
                    "(its proxy stays restricted to root)")
    nft = which("nft")
    if not nft:
        raise Fatal("nftables is needed to keep other local users off the update proxy; "
                    "not updating")
    uids = ", ".join(str(u) for u in _allowed_uids())
    rules = ("table inet %s {\n chain out {\n  type filter hook output priority 0; policy accept;\n"
             "  ip daddr 127.0.0.1 tcp dport { %s } meta skuid != { %s } reject\n }\n}\n"
             % (GUARD_TABLE, ", ".join(str(p) for p in ports), uids))
    unguard()
    if run([nft, "-f", "-"], check=False, input_text=rules).returncode != 0:
        raise Fatal("could not restrict the update proxy to root; not updating")


def _old_client_gone(use_unit: bool) -> bool:
    """Stop any update tor client left from an earlier run; True once none runs."""
    if use_unit:
        run(["systemctl", "stop", UNIT + ".service"], check=False)
        run(["systemctl", "reset-failed", UNIT + ".service"], check=False)
        if run(["systemctl", "is-active", "--quiet", UNIT + ".service"],
               check=False).returncode == 0:
            return False
    pgrep = which("pgrep")
    if not pgrep and not use_unit:
        return False                    # cannot confirm the old client is gone: fail closed
    if pgrep:
        def left():
            return run([pgrep, "-u", UPDATE_USER, "-f", TORRC], check=False).returncode == 0
        if left():
            run(["pkill", "-u", UPDATE_USER, "-f", TORRC], check=False)
            for _ in range(30):
                if not left():
                    break
                time.sleep(1)
            else:
                run(["pkill", "-KILL", "-u", UPDATE_USER, "-f", TORRC], check=False)
                time.sleep(2)
        if left():
            return False
    return True


def unguard() -> None:
    nft = which("nft")
    if nft:
        run([nft, "delete", "table", "inet", GUARD_TABLE], check=False)


def _mark_stuck() -> None:
    global _STUCK
    _STUCK = True
    try:
        write_file(STUCK_MARK, "1\n", 0o600)
    except (OSError, Fatal):
        pass


def _port(value: str) -> int:
    # GETINFO net/listeners/socks -> "127.0.0.1:41234" (quoted, space-separated)
    first = value.split()[0].strip('"') if value.split() else ""
    try:
        return int(first.rsplit(":", 1)[1])
    except (IndexError, ValueError):
        raise Fatal("update tor client did not report its proxy port (%r)" % value)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def tor_proxy(tor_bin: str, bridge_lines: list, systemd: bool = True,
              timeout: float = BOOTSTRAP_TIMEOUT):
    """Yield (socks_url, http_url) once the client has bootstrapped.

    Order matters: the ports are chosen and firewalled (root/_apt only)
    BEFORE tor starts, tor must then report exactly those ports, and on the
    way out tor is stopped BEFORE the restriction is lifted. The proxy is
    never reachable by other users at any moment of its life."""
    ensure_dir(UPDATE_DIR, 0o700, UPDATE_USER)
    ensure_dir(DATA_DIR, 0o700, UPDATE_USER)
    socks, http = _free_port(), _free_port()
    while http == socks:
        http = _free_port()
    write_file(TORRC, torrc_text(bridge_lines, socks, http), 0o600, UPDATE_USER, UPDATE_USER)
    for stale in (CONTROL, COOKIE):
        if os.path.lexists(stale):
            os.unlink(stale)
    proc = None
    use_unit = bool(systemd and which("systemd-run"))
    # Any client from an earlier run must be gone BEFORE the guard is
    # rewritten: rewriting it would expose that client's proxy.
    if not _old_client_gone(use_unit):
        _mark_stuck()
        raise Fatal("an update tor client from an earlier run is still running and could not be "
                    "stopped; its proxy stays restricted to root; not updating")
    if os.path.lexists(STUCK_MARK) and not _STUCK:
        os.unlink(STUCK_MARK)            # that client is gone now
    guard_ports([socks, http])
    try:
        if use_unit:
            # SELinux: the client must enter tor's tor_t domain, which
            # NoNewPrivileges forbids (see host.selinux_unit_values).
            nnp = "no" if selinux_enabled() else "yes"
            restorecon(UPDATE_DIR, recursive=True)
            run(["systemd-run", "--quiet", "--collect", "--unit", UNIT,
                 "-p", "User=" + UPDATE_USER, "-p", "Group=" + UPDATE_USER,
                 "-p", "NoNewPrivileges=" + nnp, "-p", "PrivateTmp=yes", "-p", "ProtectHome=yes",
                 "-p", "ProtectSystem=strict", "-p", "ReadWritePaths=" + UPDATE_DIR,
                 "-p", "LimitCORE=0",
                 tor_bin, "--defaults-torrc", "/dev/null", "-f", TORRC])
        else:
            proc = subprocess.Popen([tor_bin, "--defaults-torrc", "/dev/null", "-f", TORRC],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    user=UPDATE_USER, group=UPDATE_USER, extra_groups=[],
                                    cwd="/", env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
        deadline = time.monotonic() + timeout
        ctl = None
        while ctl is None:
            if time.monotonic() > deadline:
                raise BootstrapFailed("update tor client did not start")
            if proc is not None and proc.poll() is not None:
                raise BootstrapFailed("update tor client exited (exit %s)" % proc.returncode)
            try:
                ctl = TorControl(CONTROL, cookie_path=COOKIE, cookie_owner=UPDATE_USER).__enter__()
            except (ControlError, OSError):
                time.sleep(1)
        try:
            last = ""
            while True:
                progress, summary = ctl.bootstrap_progress()
                if progress >= 100:
                    break
                last = "%d%%: %s" % (progress, summary)
                if time.monotonic() > deadline:
                    raise BootstrapFailed("update tor client did not bootstrap within %d s (%s)"
                                          % (timeout, last), bridge_fault=True)
                time.sleep(2)
            got_socks = _port(ctl.getinfo("net/listeners/socks").get("net/listeners/socks", ""))
            got_http = _port(ctl.getinfo("net/listeners/httptunnel")
                             .get("net/listeners/httptunnel", ""))
        finally:
            ctl.__exit__(None, None, None)
        if (got_socks, got_http) != (socks, http):
            raise Fatal("update tor client is not listening on the guarded ports")
        info("update tor client ready; package downloads go through Tor")
        yield ("socks5h://127.0.0.1:%d" % socks, "http://127.0.0.1:%d" % http)
    finally:
        stopped = True
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    stopped = False
        elif use_unit:
            run(["systemctl", "stop", UNIT + ".service"], check=False)
            stopped = run(["systemctl", "is-active", "--quiet", UNIT + ".service"],
                          check=False).returncode != 0
        if stopped:
            unguard()                  # only once tor is really gone
        else:
            # Never expose a live proxy: keep the restriction in place.
            _mark_stuck()
            warn("the update tor client did not stop; its ports stay restricted to root")
