"""The installer (``install.sh`` -> ``onionlab install``). Idempotent: re-running
it upgrades onionlab and applies configuration changes."""

from __future__ import annotations

import grp
import os
import pwd
import shutil
import socket
import sys
import time

from . import __version__, bridges, hardening, host, identity, offline, tor
from .common import (APP_CONFIG_PATH, HS_DIR, APP_SOCKET, WEB_GROUP, UPDATE_DIR, UPDATE_USER, APP_DATA_DIR, APP_USER, CLI_PATH, CONFIG_PATH, ETC_DIR, LIB_DIR, LOG_DIR,
                     PACKAGE_DIR, STATE_DIR, TOR_USER, TORRC_PATH, UNIT_APP, UNIT_FIREWALL,
                     UNIT_TOR, TIMER_UPDATE, TIMER_WATCHDOG, OPENRC_PERIODIC, Distro, Fatal,
                     Output, Services, chown_tree, ensure_dir, in_container, info, load_state, ok, run, save_state, warn,
                     selinux_enabled, which, write_file, user_exists)
from .packages import Packages
from .settings import Settings
from .torctl import ControlError, TorControl

UNITS_SRC = os.path.join(PACKAGE_DIR, "units")
SYSTEMD_DIR = "/etc/systemd/system"


# ======================================================================= helpers

def _create_system_user(name: str) -> bool:
    if user_exists(name):
        # Reused only if it is the kind of account onionlab creates: a
        # system uid without a login shell (never a person's account).
        pw = pwd.getpwnam(name)
        if pw.pw_uid >= 1000 or pw.pw_uid == 0 or \
                os.path.basename(pw.pw_shell or "") not in ("nologin", "false"):
            raise Fatal("an account named %s already exists and is not a system account "
                        "without login; refusing to use it" % name)
        return False
    nologin = which("nologin") or "/sbin/nologin"
    if which("useradd"):
        run(["useradd", "--system", "--user-group", "--no-create-home",
             "--home-dir", "/nonexistent", "--shell", nologin, name])
    elif which("adduser"):  # busybox (Alpine)
        run(["addgroup", "-S", name])
        run(["adduser", "-S", "-D", "-H", "-h", "/nonexistent", "-s", nologin, "-G", name, name])
    else:
        raise Fatal("cannot create system users: neither useradd nor adduser found")
    return True


def _ensure_web_group(state: dict) -> None:
    """The group allowed to open the app's Unix socket: only tor's user is
    a member (the app chowns its socket to it via SupplementaryGroups)."""
    try:
        grp.getgrnam(WEB_GROUP)
    except KeyError:
        if which("groupadd"):
            run(["groupadd", "--system", WEB_GROUP])
        elif which("addgroup"):
            run(["addgroup", "-S", WEB_GROUP])
        else:
            raise Fatal("cannot create system groups: neither groupadd nor addgroup found")
        state["web_group_created"] = True
    group = grp.getgrnam(WEB_GROUP)
    strangers = [m for m in group.gr_mem if m not in (TOR_USER, APP_USER)] + \
        [pw.pw_name for pw in pwd.getpwall()
         if pw.pw_gid == group.gr_gid and pw.pw_name not in (TOR_USER, APP_USER)]
    if strangers:
        raise Fatal("the group %s (which may open the web app's socket) has other members: %s"
                    % (WEB_GROUP, ", ".join(sorted(set(strangers)))))
    if TOR_USER not in grp.getgrnam(WEB_GROUP).gr_mem:
        if which("usermod"):
            run(["usermod", "-a", "-G", WEB_GROUP, TOR_USER])
        else:
            run(["addgroup", TOR_USER, WEB_GROUP])
    if APP_USER not in grp.getgrnam(WEB_GROUP).gr_mem:
        # The app joins too so it may hand its socket to this group (OpenRC
        # has no SupplementaryGroups=).
        if which("usermod"):
            run(["usermod", "-a", "-G", WEB_GROUP, APP_USER])
        else:
            run(["addgroup", APP_USER, WEB_GROUP])


def _config_key_dir(repo: str, value: str) -> str:
    """[tor] identity must name a folder INSIDE the repository (it is
    deleted after installing): never absolute, never the repository itself
    or anything outside it, no symlinks on the way."""
    if os.path.isabs(value) or not value.strip(" ./"):
        raise Fatal("[tor] identity must be a folder inside the repository, such as "
                    "identity/<address>.onion (got %r); use --identity for a key elsewhere"
                    % value)
    root = os.path.realpath(repo)
    path = os.path.normpath(os.path.join(root, value))
    keys = os.path.join(root, "identity")
    if not path.startswith(keys + os.sep):
        raise Fatal("[tor] identity %r must be a folder inside identity/ (such as "
                    "identity/<address>.onion): it is deleted after installing" % value)
    probe = root
    for part in os.path.relpath(path, root).split(os.sep):
        probe = os.path.join(probe, part)
        if os.path.islink(probe):
            raise Fatal("[tor] identity %r goes through a symlink (%s); refusing" % (value, probe))
    return path


def _remove_key_copies(repo: str, key_dir: str) -> bool:
    """Delete the installed key folder and every other key folder that came
    along in the repository's identity/ directory; say so if it fails.
    Returns True if ``key_dir`` is gone."""
    targets = [key_dir]
    keys = os.path.join(os.path.realpath(repo), "identity")
    if os.path.isdir(keys) and not os.path.islink(keys):
        targets += [os.path.join(keys, n) for n in os.listdir(keys)
                    if os.path.isfile(os.path.join(keys, n, "hs_ed25519_secret_key"))]
    for path in dict.fromkeys(targets):
        if os.path.islink(path):
            os.unlink(path)
            continue
        if os.path.isdir(path):
            shutil.rmtree(path, ignore_errors=True)
        if os.path.lexists(path):
            warn("could not delete the key copy %s: delete it by hand (the address is installed; "
                 "keep your original offline)" % path)
        else:
            info("removed the copy of an address key from %s (keep your original offline)"
                 % os.path.relpath(path, repo))
    return not os.path.lexists(key_dir)


def _copy_tree(src: str, dst: str) -> None:
    # A symlink in the repository could pull any file (say /etc/shadow) into
    # the world-readable program directory: refuse them.
    for root, dirs, files in os.walk(src):
        for name in dirs + files:
            if os.path.islink(os.path.join(root, name)):
                raise Fatal("the repository contains a symlink, refusing to install it: %s"
                            % os.path.join(root, name))
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".*"),
                    symlinks=True)


def _install_files(repo: str, settings: Settings) -> None:
    """Replace the installed program files atomically (stage, then swap)."""
    staging = LIB_DIR + ".new"
    if os.path.islink(staging):
        os.unlink(staging)
    elif os.path.exists(staging):
        shutil.rmtree(staging)
    os.makedirs(staging)
    _copy_tree(os.path.join(repo, "app", "onionlab_app"), os.path.join(staging, "onionlab_app"))
    shutil.copy2(os.path.join(repo, "app", "onionlab-app"), os.path.join(staging, "onionlab-app"))
    _copy_tree(PACKAGE_DIR, os.path.join(staging, "onionlab_admin"))
    site = os.path.join(repo, "site")
    if os.path.isdir(site):
        _copy_tree(site, os.path.join(staging, "site"))
    else:
        os.makedirs(os.path.join(staging, "site"))
    for doc in ("README.md", "LICENSE"):
        if os.path.isfile(os.path.join(repo, doc)):
            shutil.copy2(os.path.join(repo, doc), os.path.join(staging, doc))
    for root, dirs, files in os.walk(staging):
        os.chown(root, 0, 0)
        os.chmod(root, 0o755)
        for name in files:
            path = os.path.join(root, name)
            os.chown(path, 0, 0)
            os.chmod(path, 0o755 if name == "onionlab-app" else 0o644)
    old = LIB_DIR + ".old"
    if os.path.exists(old):
        shutil.rmtree(old)
    if os.path.exists(LIB_DIR):
        os.rename(LIB_DIR, old)
    os.rename(staging, LIB_DIR)
    if os.path.exists(old):
        shutil.rmtree(old)

    launcher = (
        "#!%s -I\n"
        "# onionlab administration CLI (installed by onionlab %s)\n"
        "import sys\n"
        "sys.dont_write_bytecode = True\n"
        "sys.path.insert(0, %r)\n"
        "from onionlab_admin.cli import main\n"
        "sys.exit(main())\n" % (sys.executable, __version__, LIB_DIR))
    write_file(CLI_PATH, launcher, 0o755)
    ensure_dir(ETC_DIR, 0o755)
    # The full configuration (bridge lines included) is root-only; the web app
    # gets a generated copy of just its own sections.
    write_file(CONFIG_PATH, settings.dump(), 0o600)
    write_file(APP_CONFIG_PATH, settings.dump_app(), 0o640, "root", WEB_GROUP)


def _render(name: str, values: dict) -> str:
    with open(os.path.join(UNITS_SRC, name), encoding="utf-8") as fh:
        text = fh.read()
    for key, value in values.items():
        text = text.replace("@%s@" % key, value)
    if "@" in "".join(line for line in text.splitlines() if line.strip().startswith("Exec")):
        raise Fatal("internal error: unrendered placeholder in %s" % name)
    return text


def _install_units(services: Services, tor_bin: str, auto_updates: bool,
                   firewall: bool = True) -> bool:
    """Write service definitions; return True if any changed."""
    nft = host.nft_binary() or "/usr/sbin/nft"
    notify = tor.has_systemd_notify(tor_bin)
    values = {
        "TOR": tor_bin, "PYTHON": sys.executable, "NFT": nft,
        "APP_NEED_FIREWALL": "need onionlab-firewall" if firewall else "# (firewall disabled)",
        "TOR_SERVICE_TYPE": "notify" if notify else "simple",
        "TOR_NOTIFY_LINES": "NotifyAccess=main\nWatchdogSec=1min" if notify else "",
    }
    values.update(host.selinux_unit_values())
    changed = False
    if services.kind == "systemd":
        for name in sorted(os.listdir(UNITS_SRC)):
            if name.endswith((".service", ".timer")):
                changed |= write_file(os.path.join(SYSTEMD_DIR, name), _render(name, values), 0o644)
        services.daemon_reload()
    else:
        for name in ("onionlab-tor", "onionlab-app", "onionlab-firewall"):
            changed |= write_file("/etc/init.d/" + name, _render(name + ".openrc", values), 0o755)
        for path, args in OPENRC_PERIODIC.items():
            if path.endswith("update") and not auto_updates:
                if os.path.exists(path):
                    os.unlink(path)
                continue
            write_file(path, "#!/bin/sh\nexec %s -I -B %s %s\n" % (sys.executable, CLI_PATH, args),
                       0o755)
    return changed


# Namespace-based sandbox options our units use: name -> (on, off). Ordered
# from least to most valuable: if a container cannot apply the full set,
# the least valuable are given up first. Unprivileged containers (rootless
# podman, many LXC/OpenVZ "VPS" plans) cannot provide some of them to a
# non-root service, sometimes only in combination.
SANDBOX_OPTIONS = (
    ("ProtectHostname", "yes", "no"), ("ProtectClock", "yes", "no"),
    ("ProtectKernelLogs", "yes", "no"), ("ProtectKernelTunables", "yes", "no"),
    ("ProtectControlGroups", "yes", "no"), ("ProtectKernelModules", "yes", "no"),
    ("ProtectProc", "invisible", "default"), ("RestrictNamespaces", "yes", "no"),
    ("PrivateDevices", "yes", "no"), ("PrivateTmp", "yes", "no"),
    ("ProtectHome", "yes", "no"), ("ProtectSystem", "strict", "no"),
    ("PrivateNetwork", "yes", "no"),
)
COMPAT_DROPIN = "50-onionlab-container-compat.conf"


def _sandbox_works(options) -> bool:
    cmd = ["systemd-run", "--wait", "--quiet", "--collect", "-p", "User=" + TOR_USER]
    for name, on, _off in options:
        cmd += ["-p", "%s=%s" % (name, on)]
    return run(cmd + ["/bin/true"], check=False, timeout=60).returncode == 0


def _container_sandbox_compat(services: Services, state: dict) -> None:
    """In a container, find (by probing, not guessing) the largest set of
    sandbox options systemd can apply, and disable only the rest. Outside
    containers every option stays on."""
    if services.kind != "systemd":
        return
    usable = list(SANDBOX_OPTIONS)
    if in_container():
        usable = [opt for opt in usable if _sandbox_works([opt])]
        while usable and not _sandbox_works(usable):
            for opt in usable:  # least valuable first
                if _sandbox_works([o for o in usable if o is not opt]):
                    usable.remove(opt)
                    break
            else:
                usable.pop(0)
    unsupported = [opt for opt in SANDBOX_OPTIONS if opt not in usable]
    for unit in (UNIT_TOR, UNIT_APP):
        path = os.path.join(SYSTEMD_DIR, unit + ".d", COMPAT_DROPIN)
        if unsupported:
            body = ["# Written by onionlab: this container cannot apply these sandbox options",
                    "[Service]"] + ["%s=%s" % (name, off) for name, _on, off in unsupported]
            write_file(path, "\n".join(body) + "\n", 0o644)
        elif os.path.exists(path):
            os.unlink(path)
    state["sandbox_relaxed"] = [name for name, _on, _off in unsupported]
    if unsupported:
        warn("container environment: these systemd sandbox options are unavailable here and "
             "were disabled for onionlab's services: %s" % ", ".join(state["sandbox_relaxed"]))
    services.daemon_reload()


def resolve_bridges(settings: Settings, pk, state: dict, refresh: bool = False) -> list:
    """Bridge lines for the configured mode. In 'auto' mode, previously
    fetched bridges that still answer are reused (no new request to the
    bridge service) unless ``refresh`` is set."""
    mode = settings.bridges_mode
    if mode == "none":
        state.pop("bridges", None)
        return []
    bundle = pk.bundle if pk is not None else offline.stage(None, Distro())
    if not bridges.pt_binary()[0] and pk is not None:
        for client in ("lyrebird", "obfs4proxy"):   # lyrebird also does webtunnel
            if pk.name(client):
                pk.try_install([client])
            if bridges.pt_binary()[0]:
                break
    if mode == "auto" and not refresh:
        bad = set(bridges.bad_keys(state))
        saved = [l for l in state.get("bridges", [])
                 if bridges.parse_line(l) and bridges.key(l) not in bad]
        if saved:
            return saved      # tor's bootstrap is the test; failures get replaced
    pool = bundle.bridges if (bundle is not None and mode == "auto") else None
    lines = bridges.select(mode, settings.bridge_lines, bridges.bad_keys(state), pool)
    state["bridges"] = lines
    return lines


def mark_bridges_bad(state: dict, lines: list) -> None:
    bridges.mark_bad(state, lines)


# A bridge set gets this long to finish bootstrapping, and may not sit at the
# same bootstrap percentage for longer than BRIDGE_STALL, before it is
# replaced. Direct (no-bridge) tor keeps the overall 10-minute deadline.
BRIDGE_BOOTSTRAP = 300
BRIDGE_STALL = 120
BRIDGE_ROUNDS = 4


class _BridgesStalled(Exception):
    pass


def _bridge_watch(start: float):
    seen = {"progress": -1, "since": start}

    def check(ctl: TorControl) -> None:
        _report_bootstrap(ctl)
        progress, summary = ctl.bootstrap_progress()
        now = time.monotonic()
        if progress >= 100:
            return
        if progress != seen["progress"]:
            seen["progress"], seen["since"] = progress, now
        if now - start > BRIDGE_BOOTSTRAP or now - seen["since"] > BRIDGE_STALL:
            raise _BridgesStalled("%d%%: %s" % (progress, summary))
    return check


def write_torrc(settings: Settings, services: Services, state: dict, tor_bin: str,
                bridge_lines: list) -> bool:
    """Render, write and verify the instance's torrc; True if it changed."""
    pow_mode = settings.pow_mode
    if pow_mode == "yes" and not tor.has_pow(tor_bin):
        raise Fatal("[tor] pow = yes but this tor build lacks the PoW module")
    pow_enabled = pow_mode == "yes" or (pow_mode == "auto" and tor.has_pow(tor_bin))
    torrc = tor.render_torrc(settings.proxy_protocol, pow_enabled,
                             settings.max_streams,
                             "stdout" if services.kind == "systemd" else "syslog",
                             bridges.torrc_lines(bridge_lines))
    changed = write_file(TORRC_PATH, torrc, 0o640, "root", TOR_USER)
    tor.verify_torrc(tor_bin, TORRC_PATH)
    return changed


def _wait_control(deadline: float, services: Services | None = None) -> TorControl:
    last = None
    while time.monotonic() < deadline:
        try:
            return TorControl().__enter__()
        except ControlError as exc:
            last = exc
            time.sleep(1)
    raise Fatal("tor control socket did not come up: %s%s"
                % (last, _tor_failure_detail(services) if services else ""))


def _tor_failure_detail(services: Services) -> str:
    """Why tor is not running, for the error message: its last log lines and,
    with SELinux, the access denials that name it."""
    out = []
    if services.kind == "systemd" and which("journalctl"):
        log = run(["journalctl", "-u", UNIT_TOR, "-n", "12", "--no-pager", "-o", "cat"],
                  check=False).stdout.strip().splitlines()
        if log:
            out.append("tor's last log lines:\n      " + "\n      ".join(log[-12:]))
    if selinux_enabled():
        denials = []
        if which("ausearch"):
            text = run(["ausearch", "-m", "AVC,USER_AVC", "-ts", "recent"], check=False).stdout
            denials = [l for l in text.splitlines() if "denied" in l and "tor" in l]
        elif which("journalctl"):
            text = run(["journalctl", "-k", "-n", "200", "--no-pager", "-o", "cat"],
                       check=False).stdout
            denials = [l for l in text.splitlines() if "avc:" in l and "denied" in l
                       and "tor" in l]
        if denials:
            out.append("SELinux denied tor:\n      " + "\n      ".join(denials[-5:]))
        else:
            out.append("SELinux is enforcing; no recent denial names tor")
    return ("\n    " + "\n    ".join(out)) if out else ""


def _report_bootstrap(ctl: TorControl) -> None:
    progress, summary = ctl.bootstrap_progress()
    if progress < 100:
        info("tor bootstrap %d%%: %s" % (progress, summary))
    else:
        info("tor bootstrapped; publishing the onion service descriptor…")


def app_check(proxy_protocol: bool, timeout: float = 5.0) -> bool:
    """Ask the web app for / over its Unix socket, the way tor does (with a
    PROXY line when the app requires one)."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(APP_SOCKET)
            head = b"PROXY TCP6 fc00:dead:beef:4dad::0:0 ::1 0 80\r\n" if proxy_protocol else b""
            sock.sendall(head + b"GET / HTTP/1.1\r\nHost: localhost\r\n"
                         b"Connection: close\r\n\r\n")
            reply = sock.recv(64)
    except OSError:
        return False
    return reply.startswith(b"HTTP/1.1 200") or reply.startswith(b"HTTP/1.0 200")


# ======================================================================= preflight

SYSTEM_TOR_UNITS = ("tor.service", "tor@default.service")


def _system_tor_running(services: Services, state: dict) -> list:
    """The distribution's own tor, if it is running or set to start at boot.
    Units onionlab masked itself are not counted (Debian's tor generator
    still shows a masked tor@default as "enabled-runtime"; it cannot start)."""
    if services.kind == "systemd":
        ours = set(state.get("masked_units", []))
        return [u for u in SYSTEM_TOR_UNITS
                if u not in ours and services.exists(u) and (
                    services.is_active(u) or
                    run(["systemctl", "is-enabled", u], check=False).stdout.strip() == "enabled")]
    return ["tor"] if os.path.exists("/etc/init.d/tor") and (
        services.is_active("tor") or services.is_enabled("tor")) else []


def _stop_system_tor(services: Services, state: dict) -> None:
    for unit in _system_tor_running(services, state):
        state.setdefault("stopped_system_tor", []).append(
            {"unit": unit, "enabled": services.is_enabled(unit),
             "active": services.is_active(unit)})
        services.disable(unit, now=True)
        if services.kind == "systemd":
            run(["systemctl", "mask", unit])
        info("stopped the distribution's own tor (%s); uninstall restores it" % unit)
    left = host.other_tor_processes()
    if left:
        raise Fatal("a tor process is still running after stopping the distribution's tor: %s"
                    % "; ".join("pid %d (%s): %s" % p for p in left))


def preflight(settings: Settings, services: Services, state: dict, args=None) -> set:
    if services.kind not in ("systemd", "openrc"):
        raise Fatal("unsupported init system (need systemd or OpenRC)")
    if settings.bridges_mode == "none" and not (args and args.allow_direct):
        raise Fatal("[tor] bridges = none connects this server to the Tor network directly "
                    "(visible to its provider); use bridges, or accept that with --allow-direct")
    running = _system_tor_running(services, state)
    stray = [p for p in host.other_tor_processes()
             if not (running and args and args.stop_system_tor)]
    if stray and not running:
        raise Fatal("another tor process is running outside onionlab's control (it connects to "
                    "the Tor network directly): %s\n  Stop it, then re-run."
                    % "; ".join("pid %d (%s): %s" % p for p in stray))
    if running and not (args and args.stop_system_tor):
        raise Fatal("the distribution's own tor is running or enabled (%s): it connects to the "
                    "Tor network directly, outside onionlab's control. Re-run with "
                    "--stop-system-tor to stop it (uninstall restores it)" % ", ".join(running))
    if os.path.exists("/etc/tor/onionlab.torrc") or os.path.exists("/etc/tor/torrc.d/onionlab.conf"):
        raise Fatal("an onionlab 0.1 installation is present (it modified the system tor).\n"
                    "  Remove it first, then re-run this installer:\n"
                    "    git show fb5d578:uninstall.sh > /tmp/uninstall-0.1.sh\n"
                    "    sudo bash /tmp/uninstall-0.1.sh --purge")
    if host.sshd_binary():
        # onionlab never leaves password logins on, so refuse before changing
        # anything unless someone can log in with a key afterwards.
        keyed = host.admins_with_keys(host.sshd_effective())
        if not keyed:
            raise Fatal("no administrator (root or a sudo/wheel user) has an authorized SSH key.\n"
                        "  onionlab turns SSH password logins off, so add your public key first:\n"
                        "    ssh-copy-id root@this-server      (from your computer), then re-run")

    signals = host.relay_signals()
    if signals and not settings.host("allow_relay_host"):
        raise Fatal("this host appears to run a public Tor relay:\n    - " + "\n    - ".join(signals)
                    + "\n  Hosting an onion service on a relay's IP address is a known "
                    "deanonymization risk\n  (relay uptime and traffic are public and can be "
                    "correlated with the service).\n  Use a separate machine, or override with "
                    "--allow-relay-host if you accept the risk.")
    if signals:
        warn("relay detected but --allow-relay-host given: proceeding")

    ssh = host.ssh_ports() if settings.host("firewall") else set()
    if settings.host("firewall"):
        allowed = {p for p, proto in settings.allow_ports if proto == "tcp"}
        allowed_udp = {p for p, proto in settings.allow_ports if proto == "udp"}
        exposed = [s for s in host.public_listeners()
                   if s["port"] not in ssh and s["port"] not in allowed] + \
            [dict(s, port=s["port"], comm="%s, UDP" % s["comm"])
             for s in host.public_udp_listeners(allowed_udp)]
        # The stock resolver's LLMNR/mDNS listeners are switched off by
        # hardening (they are never a service the operator meant to run).
        stock = [s for s in exposed if host.stock_resolver_listener(s)]
        exposed = [s for s in exposed if s not in stock]
        if stock:
            info("systemd-resolved listens on port(s) %s (LLMNR/mDNS); they will be switched off"
                 % ", ".join(sorted({str(s["port"]) for s in stock})))
        if exposed:
            listing = "\n    - ".join("port %d (%s)" % (s["port"], s["comm"]) for s in exposed)
            raise Fatal("these services listen on public addresses:\n    - " + listing +
                        "\n  The firewall would block them. Public services on the same machine "
                        "also weaken\n  the onion service's anonymity (they share its IP address). "
                        "Either stop them, keep them\n  reachable knowingly with --allow-port "
                        "PORT, or skip the firewall with --no-firewall.")
        if not ssh:
            warn("no SSH server detected; the firewall will allow no inbound connections at all")
    return ssh


# ======================================================================= main flow

def summary_lines(settings: Settings, services: Services) -> list:
    lines = [
        "install a dedicated tor instance (own user, data and control socket) and the web app",
        "web app on a Unix socket only tor can open (no TCP port, no network access)",
    ]
    if settings.host("firewall"):
        lines.append("firewall: block all inbound traffic except SSH%s"
                     % (" and " + ", ".join(settings.allow_ports_raw) if settings.allow_ports_raw else ""))
    lines.append("SSH: key-only logins (passwords and keyboard-interactive off)")
    if settings.host("auto_updates"):
        lines.append("daily automatic tor + security updates")
    if settings.host("time_sync"):
        lines.append("ensure the clock is synchronised (tor needs it)")
    if settings.bridges_mode != "none":
        lines.append("connect to Tor through %s bridges (hides Tor use from the hosting network)"
                     % settings.bridges_mode)
    return lines


def confirm(lines: list, assume_yes: bool) -> None:
    if assume_yes or not sys.stdin.isatty():
        return
    print("onionlab %s will:" % __version__)
    for line in lines:
        print("  - " + line)
    reply = input("Proceed? [y/N] ").strip().lower()
    if not reply.startswith("y"):
        raise Fatal("aborted")


def install(args) -> int:
    if os.geteuid() != 0:
        raise Fatal("the installer must run as root (sudo ./install.sh)")
    Output.quiet = args.quiet
    os.umask(0o022)
    services = Services()
    distro = Distro()
    if distro.family is None:
        # Refuse before changing anything.
        raise Fatal("unsupported distribution: %s (supported: Debian/Ubuntu, Fedora, "
                    "RHEL/Rocky/Alma/CentOS, Arch, openSUSE, Alpine)" % distro.pretty)
    repo = os.path.abspath(args.repo)
    config_path = args.config or os.path.join(repo, "config", "onionlab.ini")
    settings = Settings.load(config_path if os.path.exists(config_path) or args.config else None)
    _apply_cli_overrides(settings, args)
    settings.validate()
    if os.path.isfile(config_path):
        settings.persist(config_path)

    ensure_dir(LOG_DIR, 0o700)
    ensure_dir(STATE_DIR, 0o700)
    state = load_state()   # may hold provenance kept by a previous uninstall
    state.setdefault("first_installed", time.strftime("%Y-%m-%d"))
    state["install_complete"] = False  # watchdog stays passive until we finish
    save_state(state)

    info("onionlab %s on %s (%s, %s)" % (__version__, distro.pretty, distro.family or "?",
                                         services.kind))
    # --identity wins; otherwise [tor] identity (relative to the repository).
    key_dir = args.identity or settings.parser.get("tor", "identity").strip()
    from_config = bool(key_dir) and not args.identity
    configured = key_dir if from_config else ""
    if from_config:
        key_dir = _config_key_dir(repo, key_dir)
    if from_config and not os.path.lexists(key_dir):
        removed = state.get("identity_removed", {})
        if removed.get("path") == configured and \
                removed.get("address") == tor.onion_address():
            # This copy deleted it after an earlier install (see below):
            # the installed address stays.
            info("[tor] identity folder was removed after the last install; keeping the "
                 "installed address %s" % removed["address"])
            key_dir, from_config = "", False
        else:
            raise Fatal("[tor] identity = %s: no such folder in this copy. Check the path (the "
                        "wizard writes identity/<address>.onion), or empty the setting to keep "
                        "the current address" % configured)
    new_identity = identity.read_identity(os.path.abspath(key_dir)) if key_dir else None
    ssh = preflight(settings, services, state, args)
    if args.stop_system_tor:
        _stop_system_tor(services, state)
        save_state(state)
    confirm(summary_lines(settings, services), args.yes)

    # ---- packages
    bundle = offline.stage(repo, distro)
    if bundle is not None:
        # Freshness: never go back to an older bundle (replay of stale,
        # possibly vulnerable packages), and refuse long-stale ones.
        if bundle.created < state.get("bundle_created", 0) and not args.allow_old_bundle:
            raise Fatal("this bundle is older than one already installed here (rollback); "
                        "build a fresh one, or pass --allow-old-bundle")
        if bundle.age_days > 180 and not args.allow_old_bundle:
            raise Fatal("this bundle is %d days old (stale packages); build a fresh one, or "
                        "pass --allow-old-bundle" % bundle.age_days)
        accepted_bundle = bundle.created     # recorded only once the install succeeds
    else:
        accepted_bundle = None
    if bundle is None:
        hint = ("build an offline bundle on your own computer: python3 wizard.py bundle "
                "--target %s:%s" % (distro.id, distro.fields.get("VERSION_ID", "?")))
        if not args.allow_direct:
            raise Fatal("no offline package bundle: this server would download tor and fetch "
                        "bridges itself, which its hosting provider can see. Either %s, or "
                        "accept that with --allow-direct" % hint)
        warn("--allow-direct: packages and bridges are fetched directly by this server "
             "(visible to the hosting provider); to avoid that, " + hint)
    pk = Packages(distro, state, bundle=bundle)
    if distro.is_el:
        pk.ensure_epel()
    tor_preinstalled = pk.installed("tor")
    if not tor_preinstalled and services.kind == "systemd":
        # Debian/Ubuntu start the distribution's tor as soon as the package is
        # installed: a direct, bridge-less connection to the Tor network
        # before onionlab could switch it off. Masking first means it never
        # starts at all. Uninstall unmasks.
        for unit in ("tor.service", "tor@default.service"):
            if run(["systemctl", "mask", unit], check=False).returncode != 0:
                raise Fatal("could not mask %s before installing tor (it would connect to the "
                            "Tor network directly)" % unit)
            masked = state.setdefault("masked_units", [])
            if unit not in masked:
                masked.append(unit)
        save_state(state)
    if distro.family == "deb" and settings.host("tor_repo"):
        if pk.setup_tor_repo() and tor_preinstalled:
            pk.upgrade(["tor"])
    wanted = ["tor", "openssl", "ca"]
    if settings.host("firewall"):
        wanted.append("nftables")
    if distro.family == "deb" and settings.host("auto_updates"):
        wanted.append("unattended")
    pk.install(wanted)
    save_state(state)
    if not tor_preinstalled:
        _disable_distro_tor(services, state)
    if services.kind == "systemd" and settings.host("auto_updates") and \
            settings.host("updates_via_tor"):
        _disable_direct_updaters(services, state)     # before tor ever starts

    tor_bin = tor.tor_binary()
    version = tor.tor_version(tor_bin)
    if version[:3] < tor.MIN_TOR:
        raise Fatal("tor %s is too old (need >= %s). On Debian/Ubuntu keep [host] tor_repo = yes; "
                    "elsewhere update the system." % (tor.version_string(version),
                                                     tor.version_string(tor.MIN_TOR)))
    ok("tor %s" % tor.version_string(version))

    # ---- users, then the firewall (it names their uids) before anything
    #      else touches the network
    for name in (TOR_USER, APP_USER, UPDATE_USER):
        if _create_system_user(name):
            state.setdefault("users_created", []).append(name)
    _ensure_web_group(state)
    save_state(state)
    if settings.host("firewall"):
        host.apply_firewall(services, ssh, settings.allow_ports, state)
    else:
        _disable_firewall(services, state)
    save_state(state)
    if settings.host("time_sync"):
        host.ensure_time_sync(services, pk, state)

    # ---- files
    ensure_dir(UPDATE_DIR, 0o700, UPDATE_USER)
    _install_files(repo, settings)
    ensure_dir(APP_DATA_DIR, 0o700, APP_USER)
    chown_tree(APP_DATA_DIR, APP_USER)   # data kept by a previous uninstall is root-owned
    check = run([sys.executable, "-I", "-B", os.path.join(LIB_DIR, "onionlab-app"),
                 "--config", APP_CONFIG_PATH, "--site-dir", os.path.join(LIB_DIR, "site"),
                 "--state-dir", APP_DATA_DIR, "--check"], check=False, as_user=APP_USER,
                as_group=WEB_GROUP)
    if check.returncode != 0:
        raise Fatal("the web app failed its configuration check:\n    "
                    + "\n    ".join((check.stderr or check.stdout).strip().splitlines()[-8:]))
    ok("program files installed to %s; app configuration valid" % LIB_DIR)

    # ---- key-only SSH and kernel/log hardening before anything is published
    host.harden_sshd(services, state)
    hardening.apply(settings, services, state, args.purge_old_logs)
    save_state(state)

    # ---- tor instance
    # Did this server already host the service (its key on disk) before now?
    had_identity = os.path.exists(os.path.join(HS_DIR, "hs_ed25519_secret_key"))
    host.selinux_setup(pk, state)
    tor.prepare_dirs()
    host.selinux_relabel()          # directories created just now get their labels
    identity_changed = False
    if new_identity and new_identity["address"] != tor.onion_address():
        services.stop(UNIT_TOR if services.kind == "systemd" else "onionlab-tor")
        backup = identity.backup_current()
        identity.install_identity(new_identity)
        identity_changed = True
        ok("onion identity set to %s%s" % (new_identity["address"],
                                           " (previous key backed up to %s)" % backup if backup else ""))
    generated = _apply_client_auth_args(args)
    bridge_lines = resolve_bridges(settings, pk, state)
    torrc_changed = write_torrc(settings, services, state, tor_bin, bridge_lines)
    mode = tor.access_mode()
    if tor.list_clients():
        tor.set_access_mode("private")
    elif mode == "private":
        raise Fatal("this onion service is private but its client authorization files are "
                    "gone; restore them, or add a client with --client-auth, before reinstalling")
    elif mode == "public" or args.public or not had_identity:
        tor.set_access_mode("public")
    else:
        # An existing service whose intended access is unknown (no record,
        # no client files): never assume public.
        raise Fatal("this onion service existed before but its access mode is unknown and it "
                    "has no client authorization files. If it is meant to be PUBLIC, re-run "
                    "with --public; if private, restore its client files first.")
    tor.verify_clients_loadable(tor_bin)   # fail closed, before anything is published
    units_changed = _install_units(services, tor_bin, settings.host("auto_updates"),
                                   state.get("firewall") == "applied")
    _container_sandbox_compat(services, state)
    save_state(state)

    # ---- firewall at boot (its rules are already active since the start)
    if state.get("firewall") == "applied":
        services.enable(UNIT_FIREWALL if services.kind == "systemd" else "onionlab-firewall")

    # ---- refuse a weaker platform unless told otherwise (before publishing)
    weaker = []
    if state.get("sandbox_relaxed"):
        weaker.append("service sandbox options unavailable here (container?): %s"
                      % ", ".join(state["sandbox_relaxed"]))
    if services.kind != "systemd":
        weaker.append("no systemd: services run without systemd's sandboxing")
    if state.get("volatile_logs") == "unverified":
        weaker.append("system logs could not be switched to memory-only here")
    if state.get("firewall") != "applied":
        weaker.append("no firewall: inbound ports are not filtered and the app's outbound "
                      "block relies on %s alone"
                      % ("systemd's PrivateNetwork" if services.kind == "systemd" else "nothing"))
    if weaker and not args.allow_weaker:
        raise Fatal("this system cannot give the full protection:\n  - %s\nRe-run with "
                    "--allow-weaker to accept that." % "\n  - ".join(weaker))
    for reason in weaker:
        warn("weaker protection (accepted with --allow-weaker): " + reason)

    # ---- start tor and wait until the descriptor is actually published
    tor_unit = UNIT_TOR if services.kind == "systemd" else "onionlab-tor"
    services.enable(tor_unit)
    restart = torrc_changed or units_changed or generated is not None or bool(args.client_auth) \
        or identity_changed or not services.is_active(tor_unit)
    rounds = BRIDGE_ROUNDS if bridge_lines else 1
    for attempt in range(1, rounds + 1):
        if restart:
            info("starting tor (first start downloads the network consensus; usually < 2 minutes)")
            try:
                services.restart(tor_unit)
            except Fatal as exc:
                raise Fatal("tor did not start: %s%s" % (exc, _tor_failure_detail(services)))
        start = time.monotonic()
        deadline = start + 600
        try:
            with _wait_control(start + 60, services) as ctl:
                address = _wait_address(deadline)
                if restart:
                    watch = _bridge_watch(start) if bridge_lines else _report_bootstrap
                    if not ctl.wait_for_upload(address, deadline, watch):
                        raise Fatal("tor did not publish the onion service within 10 minutes "
                                    "(check: journalctl -u onionlab-tor)")
                elif not ctl.has_descriptor(address):
                    raise Fatal("tor is running but has no onion service descriptor")
            break
        except _BridgesStalled as exc:
            mark_bridges_bad(state, bridge_lines)
            save_state(state)
            if attempt == rounds or settings.bridges_mode != "auto":
                raise Fatal("tor could not bootstrap through the bridges (%s); %s" % (
                    exc, "tried %d sets" % rounds if settings.bridges_mode == "auto"
                    else "add other bridge lines to [tor] bridge_lines, or use bridges = auto"))
            warn("bridges too slow or blocked (bootstrap %s); trying another set" % exc)
            bridge_lines = resolve_bridges(settings, pk, state, refresh=True)
            write_torrc(settings, services, state, tor_bin, bridge_lines)
            save_state(state)
            restart = True
    ok("onion service published: %s" % address)

    # ---- app
    app_unit = UNIT_APP if services.kind == "systemd" else "onionlab-app"
    services.enable(app_unit)
    services.restart(app_unit)
    for _ in range(30):
        if app_check(settings.proxy_protocol):
            break
        time.sleep(1)
    else:
        journal = services.journal(app_unit, 15)
        raise Fatal("the web app did not answer on its socket\n%s" % journal)
    ok("web app answering on its Unix socket (reachable only by tor)")

    # ---- periodic jobs, SSH
    if services.kind == "systemd":
        services.enable(TIMER_WATCHDOG, now=True)
        if settings.host("auto_updates"):
            services.enable(TIMER_UPDATE, now=True)
            if settings.host("updates_via_tor"):
                _disable_direct_updaters(services, state)   # again: packages may add timers
        else:
            services.disable(TIMER_UPDATE)
    else:
        _ensure_openrc_cron(services, state)

    if accepted_bundle is not None:
        # Never record a time in the future (a slightly fast clock on the
        # builder must not lock out later bundles).
        state["bundle_created"] = max(min(accepted_bundle, int(time.time())),
                                      state.get("bundle_created", 0))
    # Consent to direct traffic is recorded, so later runs (daily updates)
    # can tell an accepted setting from a config edited after the fact.
    state["allow_direct"] = bool(args.allow_direct)
    if from_config and new_identity:
        # The key now lives where tor keeps it; a second copy on this server
        # would only be another place to steal it from. The original stays
        # on the operator's computer.
        if _remove_key_copies(repo, key_dir):
            # Recorded only once the folder is really gone.
            state["identity_removed"] = {"path": configured,
                                         "address": new_identity["address"]}
    state.update({"install_complete": True, "version": __version__,
                  "init": services.kind, "family": distro.family})
    save_state(state)
    _print_summary(address, generated, args.quiet)
    return 0


def _apply_cli_overrides(settings: Settings, args) -> None:
    if args.allow_port:
        merged = settings.allow_ports_raw + list(args.allow_port)
        settings.set("host", "allow_ports", " ".join(dict.fromkeys(merged)))
    for flag, key in (("no_firewall", "firewall"),
                      ("no_auto_updates", "auto_updates"), ("no_tor_repo", "tor_repo"),
                      ("no_time_sync", "time_sync")):
        if getattr(args, flag):
            settings.set("host", key, "no")
    if args.allow_relay_host:
        settings.set("host", "allow_relay_host", "yes")
    if args.bridges:
        settings.set("tor", "bridges", args.bridges)


def _apply_client_auth_args(args):
    """Handle --client-auth KEY|generate. Returns generated (name, private) or None."""
    generated = None
    for value in args.client_auth or []:
        existing = tor.list_clients()
        name = "client%d" % (len(existing) + 1)
        while name in existing:
            name += "x"
        if value == "generate":
            public, private = tor.generate_client_keypair()
            tor.write_client(name, public)
            generated = (name, private)
        else:
            key = tor.normalize_client_key(value)
            if key in existing.values():
                continue
            tor.write_client(name, key)
        ok("client authorization: added %s" % name)
    return generated


def _wait_address(deadline: float) -> str:
    while time.monotonic() < deadline:
        address = tor.onion_address()
        if address:
            return address
        time.sleep(1)
    raise Fatal("tor did not create the onion service identity")


def _disable_distro_tor(services: Services, state: dict) -> None:
    """Installing the tor package on Debian/Ubuntu auto-starts a client tor we
    do not need. If the package was installed just now, switch it off."""
    if services.kind != "systemd":
        return
    for unit in ("tor.service", "tor@default.service"):
        if services.exists(unit) and (services.is_enabled(unit) or services.is_active(unit)):
            services.disable(unit, now=True)
            state.setdefault("disabled_units", []).append(unit)
            info("disabled the distribution's default tor service (%s); onionlab uses its own" % unit)


# The distribution's own update timers fetch directly (and, with the Tor
# Project repository configured, would contact torproject.org daily).
# onionlab-update replaces them, through Tor; uninstall re-enables them.
DIRECT_UPDATERS = ("apt-daily.timer", "apt-daily-upgrade.timer", "dnf-makecache.timer",
                   "dnf5-makecache.timer", "dnf-automatic.timer", "dnf-automatic-install.timer",
                   "unattended-upgrades.service")


def _disable_direct_updaters(services: Services, state: dict) -> None:
    for unit in DIRECT_UPDATERS:
        # "alias" (e.g. Fedora's dnf5-makecache.timer -> dnf-makecache.timer)
        # follows its target; only real units are switched off and recorded.
        enabled = run(["systemctl", "is-enabled", unit], check=False).stdout.strip()
        if enabled in ("enabled", "enabled-runtime") or (
                enabled not in ("alias", "") and services.is_active(unit)):
            services.disable(unit, now=True)
            disabled = state.setdefault("disabled_updaters", [])
            if unit not in disabled:
                disabled.append(unit)
            info("disabled %s (it would update directly; onionlab updates through Tor)" % unit)
        state_now = run(["systemctl", "is-enabled", unit], check=False).stdout.strip()
        if state_now in ("enabled", "enabled-runtime") or services.is_active(unit):
            raise Fatal("could not switch off %s (it would update directly)" % unit)


def _disable_firewall(services: Services, state: dict) -> None:
    if state.get("firewall") == "applied":
        services.disable(UNIT_FIREWALL if services.kind == "systemd" else "onionlab-firewall")
        host.remove_firewall()
        state["firewall"] = "disabled"


def _ensure_openrc_cron(services: Services, state: dict) -> None:
    if not services.is_enabled("crond"):
        services.enable("crond", now=True)
        state["enabled_crond"] = True


def _print_summary(address: str, generated, quiet: bool) -> None:
    if quiet:
        print("http://%s" % address)
        if generated:
            print("%s:descriptor:x25519:%s" % (address[:-6], generated[1]))
        return
    print()
    print("onionlab %s is running." % __version__)
    print()
    print("  Onion address : http://%s" % address)
    print("  Status        : sudo onionlab status")
    print("  Client auth   : sudo onionlab client-auth --help")
    print("  Uninstall     : sudo onionlab uninstall")
    if generated:
        name, private = generated
        print()
        print("  Client authorization is ON. Give the authorized person this private key")
        print("  (shown once; it is NOT stored on this server):")
        print()
        print("    Tor Browser key : %s" % private)
        print("    tor daemon file : <ClientOnionAuthDir>/%s.auth_private containing" % name)
        print("                      %s:descriptor:x25519:%s" % (address[:-6], private))
    print()
