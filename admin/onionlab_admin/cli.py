"""``onionlab`` command line."""

from __future__ import annotations

import contextlib
import fcntl
import os
import argparse
import sys
import traceback

from . import __version__
from .common import LOG_DIR, STATE_DIR, Fatal, error


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="onionlab",
                                     description="Manage the onionlab onion service.")
    parser.add_argument("--version", action="version", version="onionlab " + __version__)
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    sub.required = True

    p = sub.add_parser("install", help="install or upgrade (normally run via install.sh)")
    p.add_argument("--repo", required=True, help=argparse.SUPPRESS)
    p.add_argument("-y", "--yes", action="store_true", help="do not ask for confirmation")
    p.add_argument("-q", "--quiet", action="store_true", help="print only the onion URL")
    p.add_argument("--config", help="onionlab.ini to use (default: config/onionlab.ini)")
    p.add_argument("--client-auth", action="append", metavar="KEY|generate",
                   help="restrict access to holders of this x25519 client key; 'generate' "
                        "creates a key pair and prints the private half (repeatable)")
    p.add_argument("--allow-port", action="append", metavar="PORT[/udp]",
                   help="keep an extra inbound port open in the firewall (repeatable)")
    p.add_argument("--no-firewall", action="store_true", help="do not manage a host firewall")
    p.add_argument("--no-auto-updates", action="store_true", help="no daily tor/security updates")
    p.add_argument("--no-tor-repo", action="store_true",
                   help="Debian/Ubuntu: use the distribution's tor, not deb.torproject.org")
    p.add_argument("--no-time-sync", action="store_true", help="do not manage time synchronisation")
    p.add_argument("--bridges", choices=("none", "auto", "manual"),
                   help="reach Tor through obfs4/webtunnel bridges (hides Tor use from the "
                        "hosting provider); manual reads [tor] bridge_lines")
    p.add_argument("--identity", metavar="DIR",
                   help="use this onion identity (e.g. a vanity key made with mkp224o)")
    p.add_argument("--allow-direct", action="store_true",
                   help="install without an offline bundle (this server then downloads "
                        "packages and bridges itself, visibly to its provider)")
    p.add_argument("--allow-weaker", action="store_true",
                   help="install even where the full protection is impossible (containers "
                        "without sandboxing, OpenRC, no firewall); the gaps are listed")
    p.add_argument("--allow-relay-host", action="store_true",
                   help="install even though this host runs a public Tor relay (not advised)")

    p = sub.add_parser("status", help="health report (local checks only)")
    p.add_argument("-q", "--quiet", action="store_true", help="only print problems")

    p = sub.add_parser("check", help="health check for automation; --heal repairs")
    p.add_argument("--heal", action="store_true")
    p.add_argument("-q", "--quiet", action="store_true")

    sub.add_parser("address", help="print the onion address")

    p = sub.add_parser("client-auth", help="manage client authorization (private service)")
    csub = p.add_subparsers(dest="action", metavar="ACTION")
    csub.required = True
    csub.add_parser("list", help="list authorized clients")
    a = csub.add_parser("add", help="authorize a client (generates a key pair if KEY is omitted)")
    a.add_argument("key", nargs="?", help="the client's x25519 public key (base32)")
    a.add_argument("--name", help="label for this client (default clientN)")
    r = csub.add_parser("remove", help="revoke a client")
    r.add_argument("name")
    r.add_argument("--yes", action="store_true", help="confirm removing the last client")

    p = sub.add_parser("identity", help="import (e.g. vanity) or export the onion identity")
    isub = p.add_subparsers(dest="action", metavar="ACTION")
    isub.required = True
    i = isub.add_parser("import", help="replace the onion address with the key in DIR "
                                       "(tor/mkp224o format); the old key is backed up")
    i.add_argument("path", metavar="DIR")
    i.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    e = isub.add_parser("export", help="copy the identity (secret key!) to a new directory")
    e.add_argument("path", metavar="DIR")

    p = sub.add_parser("update", help="update tor and apply security updates")
    p.add_argument("--auto", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("-q", "--quiet", action="store_true")

    p = sub.add_parser("uninstall", help="remove onionlab")
    p.add_argument("--purge", action="store_true",
                   help="also destroy the onion identity (address) and the accounts database")
    p.add_argument("--remove-packages", action="store_true",
                   help="also remove packages onionlab installed (tor, nftables, ...)")
    p.add_argument("-y", "--yes", action="store_true")
    return parser


# Commands that change the system take one lock, so install, update,
# watchdog repairs, key changes and uninstall never run at the same time.
MUTATING = ("install", "check", "client-auth", "update", "identity", "uninstall")


@contextlib.contextmanager
def exclusive(wait: bool):
    # In the root-only state directory: writable inside the watchdog's sandbox.
    os.makedirs(STATE_DIR, 0o700, exist_ok=True)
    fd = os.open(os.path.join(STATE_DIR, "lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except BlockingIOError:
            yield False
            return
        yield True
    finally:
        os.close(fd)


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if os.geteuid() == 0 and args.command != "uninstall":
        # /run is a tmpfs: this log never reaches the disk and is gone after a
        # reboot. Uninstall removes it and must not recreate it.
        try:
            os.mkdir(LOG_DIR, 0o700)
        except OSError:
            pass
    from . import install, ops
    handlers = {
        "install": install.install, "status": ops.status, "check": ops.check,
        "address": ops.address, "client-auth": ops.client_auth, "update": ops.update,
        "identity": ops.identity_cmd,
        "uninstall": ops.uninstall,
    }
    try:
        if args.command in MUTATING and os.geteuid() == 0:
            background = args.command in ("check", "update") and getattr(args, "auto", False) \
                or (args.command == "check" and getattr(args, "quiet", False))
            with exclusive(wait=not background) as held:
                if not held:
                    return 0    # another onionlab operation is running; try next time
                return handlers[args.command](args)
        return handlers[args.command](args)
    except Fatal as exc:
        error(str(exc))
        return 1
    except KeyboardInterrupt:
        error("interrupted")
        return 130
    except Exception:
        error("unexpected error (please report):\n" + traceback.format_exc())
        return 1


if __name__ == "__main__":
    sys.exit(main())
