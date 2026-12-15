"""Day-2 operations: status, watchdog healing, client auth, updates, uninstall."""

from __future__ import annotations

import json
import os
import sys
import time

from . import host, identity, tor
from .common import (UPDATE_DIR, APP_DATA_DIR, CLI_PATH, CONFIG_PATH, ETC_DIR, LIB_DIR, LOG_DIR,
                     OPENRC_PERIODIC, OPENRC_SERVICES, STATE_DIR, SYSTEMD_UNITS, TOR_DATA_DIR,
                     TOR_RUN_DIR, TOR_USER, APP_USER, UNIT_APP, UNIT_FIREWALL, UNIT_TOR,
                     TIMER_UPDATE, TIMER_WATCHDOG, WATCHDOG_STATE_PATH, Distro, Fatal, Output,
                     Services, chown_tree, in_container, info, load_state, ok, remove_path, run, save_state, warn,
                     which, write_file)
from .install import app_check
from .packages import Packages
from .settings import Settings
from .torctl import ControlError, TorControl, wait_published

TOR_RESTART_COOLDOWN = 30 * 60      # never restart tor more often than this
STUCK_GRACE = 20 * 60               # tolerate "not bootstrapped / no descriptor" this long


def _require_root() -> None:
    if os.geteuid() != 0:
        raise Fatal("this command must run as root (sudo onionlab ...)")


def _require_installed(state: dict) -> None:
    if not state.get("version"):
        raise Fatal("onionlab is not installed (run install.sh)")


def _unit(services: Services, systemd_name: str) -> str:
    return systemd_name if services.kind == "systemd" else systemd_name.replace(".service", "")


# ======================================================================= status

class Report:
    def __init__(self, quiet: bool):
        self.quiet = quiet
        self.failures = 0
        self.warnings = 0

    def ok(self, msg):
        if not self.quiet:
            print("  [ ok ] " + msg)

    def warn(self, msg):
        self.warnings += 1
        print("  [warn] " + msg)

    def fail(self, msg):
        self.failures += 1
        print("  [FAIL] " + msg)

    def note(self, msg):
        if not self.quiet:
            print("  [info] " + msg)


def status(args) -> int:
    _require_root()
    state = load_state()
    _require_installed(state)
    services = Services()
    settings = Settings.load(CONFIG_PATH)
    r = Report(args.quiet)
    if not args.quiet:
        print("onionlab %s status" % state.get("version"))

    # services
    for unit, what in ((UNIT_TOR, "tor instance"), (UNIT_APP, "web app")):
        name = _unit(services, unit)
        (r.ok if services.is_active(name) else r.fail)("%s (%s) %s" % (
            what, name, "running" if services.is_active(name) else "NOT running"))
    if services.kind == "systemd":
        (r.ok if services.is_active(TIMER_WATCHDOG) else r.warn)(
            "watchdog timer " + ("active" if services.is_active(TIMER_WATCHDOG) else "inactive"))
        if settings.host("auto_updates"):
            (r.ok if services.is_active(TIMER_UPDATE) else r.warn)(
                "update timer " + ("active" if services.is_active(TIMER_UPDATE) else "inactive"))

    # tor, via the local control socket only
    address = tor.onion_address()
    try:
        with TorControl() as ctl:
            running = ctl.version()
            installed = tor.version_string(tor.tor_version())
            if running and not installed.startswith(running.split("-")[0].rstrip(".")):
                r.warn("tor %s is running but %s is installed (restart pending)" % (running, installed))
            else:
                r.ok("tor version %s" % running)
            progress, summary = ctl.bootstrap_progress()
            (r.ok if progress == 100 else r.fail)("bootstrap %d%% (%s)" % (progress, summary))
            circuit = ctl.getinfo("status/circuit-established").get("status/circuit-established")
            (r.ok if circuit == "1" else r.fail)("circuits " + ("established" if circuit == "1" else "not established"))
            if address and ctl.has_descriptor(address):
                r.ok("onion service descriptor built and published")
            else:
                r.fail("no onion service descriptor")
            if ctl.getconf("UseBridges") == ["1"]:
                r.ok("connected through %d %s bridge(s)" % (len(ctl.getconf("Bridge")),
                                                           settings.bridges_mode))
            socks = ctl.getconf("SocksPort")
            (r.ok if socks in (["0"], []) else r.fail)(
                "SocksPort disabled (service tor carries no client traffic)" if socks in (["0"], [])
                else "SocksPort is enabled: %s" % socks)
    except ControlError as exc:
        r.fail("tor control: %s" % exc)
    if address:
        r.note("address: http://%s" % address)
    ssl = tor.openssl_version()
    if tor.pq_link_tls():
        r.ok("post-quantum (X25519+ML-KEM-768) TLS to relays available (OpenSSL %s)"
             % ".".join(map(str, ssl)))
    else:
        r.note("no post-quantum link TLS: tor is linked against OpenSSL %s (needs >= 3.5 and "
               "tor >= 0.4.8.17; e.g. Debian 13, Fedora 42+)" % (".".join(map(str, ssl)) or "?"))
    clients = tor.list_clients()
    r.note("client authorization: %s" % ("%d client(s): %s" % (len(clients), ", ".join(clients))
                                        if clients else "off (anyone with the address can connect)"))

    # app
    (r.ok if app_check(settings.proxy_protocol) else r.fail)(
        "web app answers on its Unix socket")
    if services.kind == "systemd":
        if host.egress_block_enforced(sys.executable):
            r.ok("app sandbox blocks all non-loopback network access")
        elif in_container():
            r.warn("this container cannot enforce the app's network sandbox (no cgroup BPF)")
        else:
            r.fail("the app's network sandbox (IPAddressDeny) is NOT enforced by this kernel")

    # host
    if state.get("firewall") == "applied":
        (r.ok if host.firewall_loaded() else r.fail)(
            "firewall table " + ("loaded" if host.firewall_loaded() else "MISSING"))
    elif settings.host("firewall"):
        r.warn("firewall requested but %s" % state.get("firewall", "not applied"))
    if state.get("sandbox_relaxed"):
        r.warn("container: sandbox options unavailable here and disabled: %s"
               % ", ".join(state["sandbox_relaxed"]))
    synced = host.time_synced(services)
    if synced is True:
        r.ok("clock synchronised")
    elif synced is False:
        r.warn("clock NOT synchronised (tor may fail to publish/fetch descriptors)")
    for signal in host.relay_signals():
        r.warn("relay on this host: " + signal)
    ssh = host.ssh_ports()
    allowed = {p for p, proto in settings.allow_ports if proto == "tcp"}
    for sock in host.public_listeners():
        if sock["port"] not in ssh and sock["port"] not in allowed and sock["comm"] != "tor":
            r.warn("public listener on port %d (%s) shares this server's IP" % (sock["port"], sock["comm"]))
    sshd = host.sshd_effective()
    if sshd.get("passwordauthentication", ["no"])[0] == "yes":
        r.warn("SSH password login is enabled")
    if os.path.exists("/run/reboot-required") or os.path.exists("/var/run/reboot-required"):
        r.warn("a reboot is required to finish installing updates")

    if not args.quiet:
        print("%d failed, %d warnings" % (r.failures, r.warnings))
    return 1 if r.failures else 0


def address(args) -> int:
    _require_root()
    addr = tor.onion_address()
    if not addr:
        raise Fatal("no onion address yet (is onionlab installed and tor running?)")
    print("http://%s" % addr)
    return 0


# ======================================================================= watchdog

def _load_watchdog() -> dict:
    try:
        with open(WATCHDOG_STATE_PATH, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def check(args) -> int:
    """Health check; with --heal, repair what is safely repairable.

    Only local signals are used (unit state, control socket, loopback HTTP):
    nothing here creates tor circuits or other network traffic.
    """
    _require_root()
    Output.quiet = args.quiet
    state = load_state()
    if not state.get("install_complete"):
        return 0  # installing or uninstalled: never interfere
    services = Services()
    settings = Settings.load(CONFIG_PATH)
    wd = _load_watchdog()
    now = time.time()
    problems = []
    tor_unit, app_unit = _unit(services, UNIT_TOR), _unit(services, UNIT_APP)

    def restart_tor(reason: str) -> None:
        last = wd.get("last_tor_restart", 0)
        if now - last < TOR_RESTART_COOLDOWN:
            problems.append("%s (tor restarted %d min ago; waiting)" % (reason, (now - last) // 60))
            return
        warn("restarting tor: %s" % reason)
        services.restart(tor_unit)
        wd["last_tor_restart"] = now
        wd.pop("stuck_since", None)

    # tor
    if not services.is_active(tor_unit):
        if args.heal:
            restart_tor("tor was not running")
        if not services.is_active(tor_unit):
            problems.append("tor not running")
    else:
        try:
            with TorControl() as ctl:
                running = ctl.version().split("-")[0]
                installed = tor.version_string(tor.tor_version())
                progress, _summary = ctl.bootstrap_progress()
                addr = tor.onion_address()
                healthy = progress == 100 and bool(addr) and ctl.has_descriptor(addr)
            if running and not installed.startswith(running.rstrip(".")):
                problems.append("tor upgraded on disk (%s -> %s)" % (running, installed))
                if args.heal:
                    restart_tor("tor binary was upgraded")
            elif healthy:
                wd.pop("stuck_since", None)
            else:
                stuck = wd.setdefault("stuck_since", now)
                problems.append("tor not ready (bootstrap %d%%, %d min)" % (progress, (now - stuck) // 60))
                if args.heal and now - stuck > STUCK_GRACE \
                        and now - wd.get("last_tor_restart", 0) >= TOR_RESTART_COOLDOWN:
                    if settings.bridges_mode == "auto":
                        _refresh_bridges(settings, services, state)
                    restart_tor("not ready for %d minutes" % ((now - stuck) // 60))
        except ControlError as exc:
            problems.append("tor control unreachable: %s" % exc)
            if args.heal:
                restart_tor("control socket unreachable")

    # app
    if not services.is_active(app_unit) or not app_check(settings.proxy_protocol):
        problems.append("web app not answering")
        if args.heal:
            warn("restarting the web app")
            services.restart(app_unit)
            time.sleep(2)
            if app_check(settings.proxy_protocol):
                problems.pop()

    # firewall (another tool may have flushed the ruleset)
    if state.get("firewall") == "applied" and not host.firewall_loaded():
        problems.append("firewall table missing")
        if args.heal and host.nft_binary():
            warn("reloading the firewall table")
            run([host.nft_binary(), "-f", "/etc/onionlab/firewall.nft"], check=False)
            if host.firewall_loaded():
                problems.pop()

    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    write_file(WATCHDOG_STATE_PATH, json.dumps(wd) + "\n", 0o600)
    for problem in problems:
        warn(problem)
    return 1 if problems else 0


def _refresh_bridges(settings, services, state) -> None:
    """Automatic bridges stop working over time (blocked, retired): fetch a
    fresh set before restarting a tor that cannot bootstrap."""
    from .install import mark_bridges_bad, resolve_bridges, write_torrc
    try:
        if settings.bridges_mode == "auto":
            mark_bridges_bad(state, state.get("bridges", []))
        lines = resolve_bridges(settings, None, state, refresh=True)
        write_torrc(settings, services, state, tor.tor_binary(), lines)
        save_state(state)
        info("fetched %d fresh bridge(s)" % len(lines))
    except Fatal as exc:
        warn("could not refresh bridges: %s" % exc)


# ======================================================================= client auth

def _apply_client_change(services: Services) -> None:
    """Reload tor and wait for it to publish a descriptor reflecting the change."""
    addr = tor.onion_address()
    if not addr:
        raise Fatal("no onion address yet")
    with TorControl() as ctl:
        published = ctl.wait_for_upload(addr, time.monotonic() + 300,
                                        trigger=lambda c: c.signal("RELOAD"))
    if not published:
        raise Fatal("tor did not publish an updated descriptor within 5 minutes")
    ok("updated descriptor published")


def client_auth(args) -> int:
    _require_root()
    state = load_state()
    _require_installed(state)
    services = Services()
    if args.action == "list":
        clients = tor.list_clients()
        if not clients:
            print("client authorization is OFF: anyone with the address can connect")
        for name, key in clients.items():
            print("%-32s %s" % (name, key))
        return 0
    if args.action == "add":
        name = args.name or "client%d" % (len(tor.list_clients()) + 1)
        if name in tor.list_clients():
            raise Fatal("a client named %r exists; remove it first or pick another --name" % name)
        private = None
        if args.key:
            public = tor.normalize_client_key(args.key)
        else:
            public, private = tor.generate_client_keypair()
        first = not tor.list_clients()
        tor.write_client(name, public)
        try:
            tor.verify_clients_loadable(tor.tor_binary())
        except Fatal:
            tor.remove_client(name)
            raise
        tor.set_access_mode("private")
        _apply_client_change(services)
        ok("client %r authorized%s" % (name, " — the service is now PRIVATE: only authorized "
                                       "clients can reach it" if first else ""))
        if private:
            addr = tor.onion_address() or "<address>"
            print("\nPrivate key for %r (shown once, not stored on this server):\n" % name)
            print("  Tor Browser key : %s" % private)
            print("  tor daemon file : %s.auth_private containing" % name)
            print("                    %s:descriptor:x25519:%s\n" % (addr[:-6], private))
        return 0
    if args.action == "remove":
        clients = tor.list_clients()
        if args.name not in clients:
            raise Fatal("no client named %r" % args.name)
        if len(clients) == 1 and not args.yes:
            raise Fatal("removing the last client makes the service PUBLIC (reachable by anyone "
                        "with the address). Re-run with --yes to confirm.")
        tor.remove_client(args.name)
        if len(clients) == 1:
            tor.set_access_mode("public")     # confirmed above with --yes
        _apply_client_change(services)
        ok("client %r removed" % args.name)
        return 0
    raise Fatal("unknown action")


# ======================================================================= identity

def identity_cmd(args) -> int:
    _require_root()
    state = load_state()
    _require_installed(state)
    services = Services()
    if args.action == "export":
        address = identity.export_identity(os.path.abspath(args.path))
        ok("identity of %s exported to %s" % (address, args.path))
        warn("this directory contains the service's SECRET KEY: anyone holding it can "
             "impersonate the service. Store it offline and encrypted.")
        return 0
    new = identity.read_identity(os.path.abspath(args.path))
    current = tor.onion_address()
    if new["address"] == current:
        ok("already using %s" % current)
        return 0
    if not args.yes:
        if not sys.stdin.isatty():
            raise Fatal("refusing to change the onion address non-interactively without --yes")
        answer = input("Replace %s with %s? The old key is backed up. [y/N] "
                       % (current or "(none)", new["address"]))
        if not answer.strip().lower().startswith("y"):
            raise Fatal("aborted")
    tor_unit = _unit(services, UNIT_TOR)
    services.stop(tor_unit)
    backup = identity.backup_current()
    identity.install_identity(new)
    services.start(tor_unit)
    deadline = time.monotonic() + 600
    try:
        published = wait_published(new["address"], deadline)
    except ControlError as exc:
        raise Fatal("tor did not come back after the identity change: %s" % exc)
    if not published:
        raise Fatal("tor did not publish %s within 10 minutes" % new["address"])
    ok("now serving http://%s" % new["address"])
    if backup:
        info("previous identity backed up to %s (restore with 'onionlab identity import %s')"
             % (backup, backup))
    return 0


# ======================================================================= update

def _apply_updates(pk, settings, args) -> None:
    pk.upgrade(["tor", "deb.torproject.org-keyring", "lyrebird", "obfs4proxy", "obfs4"])
    if settings.host("auto_updates") or not args.auto:
        pk.security_upgrade()


def update(args) -> int:
    _require_root()
    Output.quiet = args.quiet
    state = load_state()
    _require_installed(state)
    settings = Settings.load(CONFIG_PATH)
    if args.auto and not settings.host("auto_updates"):
        return 0
    if not state.get("install_complete"):
        # Never update in the middle of (or after a failed) install: the
        # direct updaters may not be off yet, and the bridges not chosen.
        raise Fatal("the installation is not complete; re-run install.sh first")
    services = Services()
    distro = Distro()
    pk = Packages(distro, state)
    if distro.family == "pac":
        if args.auto:
            info("Arch Linux: automatic partial upgrades are unsupported; run 'pacman -Syu' regularly")
            return 0
        raise Fatal("Arch Linux supports only full upgrades: run 'pacman -Syu', then "
                    "'onionlab check --heal' restarts tor if it was upgraded")
    before = tor.tor_version()
    if settings.host("updates_via_tor"):
        from .torclient import tor_proxy
        try:
            lines = state.get("bridges", []) if settings.bridges_mode != "none" else []
            if settings.bridges_mode != "none" and not lines:
                raise Fatal("bridges are configured but none are recorded; run "
                            "'onionlab check --heal' or re-run install.sh")
            with tor_proxy(tor.tor_binary(), lines, services.kind == "systemd") as proxy:
                pk = Packages(distro, state, proxy=proxy)
                try:
                    _apply_updates(pk, settings, args)
                finally:
                    pk.close()
        except Fatal as exc:
            # Never fall back to a direct connection.
            raise Fatal("updates skipped (they only run through Tor): %s" % exc)
    else:
        _apply_updates(pk, settings, args)
    after = tor.tor_version()
    if after != before:
        info("tor upgraded %s -> %s; restarting the instance" % (tor.version_string(before),
                                                              tor.version_string(after)))
        services.restart(_unit(services, UNIT_TOR))
    ok("updates applied (tor %s)" % tor.version_string(after))
    return 0


# ======================================================================= uninstall

def uninstall(args) -> int:
    _require_root()
    state = load_state()
    services = Services()
    if not args.yes and sys.stdin.isatty():
        what = "everything including the onion identity and accounts database" if args.purge \
            else "onionlab (keeping the onion identity and accounts database)"
        if not input("Remove %s? [y/N] " % what).strip().lower().startswith("y"):
            raise Fatal("aborted")

    # services
    if services.kind == "systemd":
        for unit in (TIMER_WATCHDOG, TIMER_UPDATE, UNIT_APP, UNIT_TOR, UNIT_FIREWALL):
            services.disable(unit, now=True)
        for unit in SYSTEMD_UNITS:
            remove_path("/etc/systemd/system/" + unit)
        services.daemon_reload()
        run(["systemctl", "reset-failed"] + list(SYSTEMD_UNITS), check=False)
    else:
        for name in OPENRC_SERVICES:
            services.disable(name, now=True)
            remove_path("/etc/init.d/" + name)
        for path in OPENRC_PERIODIC:
            remove_path(path)
    host.remove_firewall()
    host.unharden_sshd(services)
    from . import hardening
    hardening.remove(services, state)
    info("services, firewall and SSH drop-in removed")

    # The distro's own tor service was auto-enabled when onionlab installed the
    # tor package and we switched it off. It stays off (or goes away with
    # --remove-packages): the machine never ran it before onionlab.
    if not args.remove_packages:
        for unit in state.get("disabled_units", []):
            if services.exists(unit):
                info("%s stays disabled (it was only enabled by the tor package install)" % unit)
    # Whatever happens to packages: remove our masks and turn the
    # distribution's own update timers back on (they were on before).
    if services.kind == "systemd":
        for unit in state.get("masked_units", []):
            run(["systemctl", "unmask", unit], check=False)
        for unit in state.get("disabled_updaters", []):
            if services.exists(unit):
                services.enable(unit, now=True)
                info("re-enabled %s" % unit)

    # files
    for path in (LIB_DIR, CLI_PATH, ETC_DIR, TOR_RUN_DIR, LOG_DIR):
        remove_path(path)
    if args.purge:
        for path in (TOR_DATA_DIR, APP_DATA_DIR):
            remove_path(path)
        info("onion identity and accounts database destroyed")
    else:
        for path in (TOR_DATA_DIR, APP_DATA_DIR):
            chown_tree(path, None)   # the service users are about to be deleted
        info("kept %s (onion identity) and %s (accounts); --purge removes them"
             % (TOR_DATA_DIR, APP_DATA_DIR))

    host.selinux_teardown(state)
    remove_path(UPDATE_DIR)
    for name in state.get("users_created", [TOR_USER, APP_USER]):
        if which("userdel"):
            run(["userdel", name], check=False)       # also drops the user group
            if which("groupdel"):
                run(["groupdel", name], check=False)  # in case USERGROUPS_ENAB is off
        elif which("deluser"):                         # busybox
            run(["deluser", name], check=False)
            run(["delgroup", name], check=False)
    if state.get("web_group_created"):
        run(["groupdel", "onionlab-web"] if which("groupdel") else ["delgroup", "onionlab-web"],
            check=False)

    # packages and repository
    try:
        distro = Distro()
        pk = Packages(distro, state)
        if state.get("tor_repo"):
            pk.remove_tor_repo()
        if args.remove_packages and state.get("packages_added"):
            added = list(reversed(state["packages_added"]))
            removed = pk.remove(added)
            if removed:
                info("removed packages onionlab installed: %s" % " ".join(removed))
            kept = [p for p in added if p not in removed and pk.installed(p)]
            if kept:
                warn("kept packages other software now depends on: %s" % " ".join(kept))
    except Fatal as exc:
        warn(str(exc))

    # Keep the record of what onionlab added to the system (so a later
    # 'uninstall --remove-packages' still knows tor etc. came from us), unless
    # it has just been acted on. Identity backups hold secret keys: purge only.
    provenance = {} if args.remove_packages else \
        {k: state[k] for k in ("packages_added", "disabled_units") if state.get(k)}
    if args.purge:
        remove_path(STATE_DIR)
    else:
        for name in os.listdir(STATE_DIR) if os.path.isdir(STATE_DIR) else []:
            if not name.startswith("identity-backup-"):
                remove_path(os.path.join(STATE_DIR, name))
    if provenance:
        save_state(provenance)
    elif os.path.isdir(STATE_DIR) and not os.listdir(STATE_DIR):
        remove_path(STATE_DIR)
    ok("onionlab uninstalled")
    return 0

