"""Kernel, crash-dump and log hardening ([host] kernel_hardening, volatile_logs).

Each piece is a drop-in file of ours, removed by uninstall:

* Crash dumps: a core dump of tor or the app would write the onion service's
  private key (or session secrets) to disk. Units set LimitCORE=0 (tor also
  marks itself non-dumpable by default); systemd-coredump is told to store
  nothing; set-uid dumps are off.
* Kernel settings (sysctl): hide kernel pointers and logs from unprivileged
  users, no unprivileged eBPF, hardened BPF JIT, stricter ptrace and
  file-link protections, SYN cookies, no ICMP redirects or source routing,
  loose reverse-path filtering, and TCP timestamps off (they expose uptime
  and clock skew, a known way to fingerprint a hidden service's host).
* Logs (systemd-journald): kept in memory only, capped, and dropped after
  two days, so the disk holds no history of tor's activity or timing.
* Name resolver (systemd-resolved): LLMNR and multicast DNS off. Both are on
  by default on some images (Fedora Cloud): they listen on public addresses
  (5355, 5353) and answer the local network with this machine's hostname.
"""

from __future__ import annotations

import os
import re
import shutil

from .common import Fatal, in_container, info, ok, run, warn, which, write_file

# "zz-" sorts after every numbered drop-in, so no later file overrides these.
SYSCTL_PATH = "/etc/sysctl.d/zz-onionlab.conf"
COREDUMP_PATH = "/etc/systemd/coredump.conf.d/zz-onionlab.conf"
JOURNALD_PATH = "/etc/systemd/journald.conf.d/zz-onionlab.conf"
RESOLVED_PATH = "/etc/systemd/resolved.conf.d/zz-onionlab.conf"
OLD_PATHS = ("/etc/sysctl.d/90-onionlab.conf", "/etc/systemd/coredump.conf.d/50-onionlab.conf",
             "/etc/systemd/journald.conf.d/50-onionlab.conf")
# Keys where a higher existing value is stricter than ours: keep it.
# rp_filter: 1 (strict) is stricter than our 2 (loose; safe on any VPS).
KEEP_IF_HIGHER = {"kernel.yama.ptrace_scope", "kernel.kptr_restrict",
                  "kernel.unprivileged_bpf_disabled",
                  "net.ipv4.conf.all.rp_filter", "net.ipv4.conf.default.rp_filter"}

SYSCTL = {
    "kernel.kptr_restrict": "2",
    "kernel.dmesg_restrict": "1",
    "kernel.unprivileged_bpf_disabled": "1",
    "net.core.bpf_jit_harden": "2",
    "kernel.yama.ptrace_scope": "1",
    "fs.suid_dumpable": "0",
    "fs.protected_symlinks": "1",
    "fs.protected_hardlinks": "1",
    "fs.protected_fifos": "2",
    "fs.protected_regular": "2",
    "net.ipv4.tcp_syncookies": "1",
    "net.ipv4.tcp_timestamps": "0",
    "net.ipv4.conf.all.rp_filter": "2",
    "net.ipv4.conf.default.rp_filter": "2",
    "net.ipv4.conf.all.accept_redirects": "0",
    "net.ipv4.conf.default.accept_redirects": "0",
    "net.ipv4.conf.all.secure_redirects": "0",
    "net.ipv4.conf.default.secure_redirects": "0",
    "net.ipv4.conf.all.send_redirects": "0",
    "net.ipv4.conf.default.send_redirects": "0",
    "net.ipv4.conf.all.accept_source_route": "0",
    "net.ipv4.conf.default.accept_source_route": "0",
    "net.ipv6.conf.all.accept_redirects": "0",
    "net.ipv6.conf.default.accept_redirects": "0",
    "net.ipv6.conf.all.accept_source_route": "0",
    "net.ipv6.conf.default.accept_source_route": "0",
    "net.ipv4.icmp_echo_ignore_broadcasts": "1",
    "net.ipv4.conf.all.log_martians": "0",
}


def _sysctl_path(key: str) -> str:
    return "/proc/sys/" + key.replace(".", "/")


def sysctl_mismatches() -> list:
    """Keys that exist here but are weaker than ours (for status)."""
    bad = []
    current = {key: _read(key) for key in SYSCTL}
    for key, want in chosen_values(current).items():
        try:
            with open(_sysctl_path(key)) as fh:
                have = fh.read().split()
        except OSError:
            continue
        if have != want.split():
            bad.append("%s=%s" % (key, " ".join(have)))
    return bad


def _read(key: str):
    try:
        with open(_sysctl_path(key)) as fh:
            return fh.read().strip()
    except OSError:
        return None


def chosen_values(current: dict) -> dict:
    """Our values, except where the system already has a stricter one."""
    chosen = {}
    for key, value in SYSCTL.items():
        have = current.get(key)
        if key.endswith("rp_filter") and have == "1":
            chosen[key] = have                     # strict beats our loose
        elif key in KEEP_IF_HIGHER and not key.endswith("rp_filter") and have is not None \
                and have.isdigit() and int(have) > int(value):
            chosen[key] = have
        else:
            chosen[key] = value
    return chosen


def apply_kernel(services, state: dict) -> None:
    current = {key: _read(key) for key in SYSCTL}
    # Remember what was there before the first install, for uninstall. If
    # our drop-in already exists but the record is gone, the live values are
    # ours, not the system's: record nothing rather than something wrong.
    if "sysctl_prior" not in state and os.path.exists(SYSCTL_PATH):
        state["sysctl_prior"] = {}
    prior = state.setdefault("sysctl_prior", {k: v for k, v in current.items() if v is not None})
    chosen = chosen_values(current)
    text = ["# onionlab kernel hardening (removed by 'onionlab uninstall')"]
    text += ["%s = %s" % kv for kv in chosen.items()]
    write_file(SYSCTL_PATH, "\n".join(text) + "\n", 0o644)
    # Apply now without depending on the sysctl binary (minimal images may
    # lack procps); the drop-in applies them at every boot. Keys this kernel
    # lacks are skipped; some are read-only in containers.
    for key, value in chosen.items():
        if key in prior:
            try:
                with open(_sysctl_path(key), "w") as fh:
                    fh.write(value)
            except OSError:
                pass
    bad = sysctl_mismatches()
    if bad:
        warn("kernel settings this system does not allow here (container or restricted "
             "kernel): %s" % ", ".join(k.split("=")[0] for k in bad))
    if services.kind == "systemd":
        write_file(COREDUMP_PATH, "# onionlab: never write crash dumps (they can hold the "
                   "onion key)\n[Coredump]\nStorage=none\nProcessSizeMax=0\n", 0o644)
    state["kernel_hardening"] = True
    ok("kernel hardening applied; crash dumps disabled")


PERSISTENT_JOURNAL = "/var/log/journal"


def _dir_size(path: str) -> int:
    total = 0
    for root, _dirs, names in os.walk(path):
        for name in names:
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                pass
    return total


def apply_logs(services, state: dict, purge_old: bool = False) -> None:
    if services.kind != "systemd":
        info("volatile_logs: not a systemd system; configure syslog retention yourself")
        return
    write_file(JOURNALD_PATH, "# onionlab: logs in memory only, short retention\n"
               "[Journal]\nStorage=volatile\nRuntimeMaxUse=64M\nMaxRetentionSec=2day\n"
               "ForwardToSyslog=no\n", 0o644)
    restarted = run(["systemctl", "restart", "systemd-journald"], check=False).returncode == 0
    if restarted and which("systemd-analyze"):
        # The effective value after every drop-in (a later one in /run or
        # /etc could override ours).
        merged = run(["systemd-analyze", "cat-config", "systemd/journald.conf"],
                     check=False).stdout
        values = re.findall(r"^\s*Storage\s*=\s*(\S+)", merged, re.M)
        if values and values[-1] != "volatile":
            raise Fatal("another journald drop-in overrides Storage=volatile (effective: %s)"
                        % values[-1])
    if not restarted:
        if not in_container():
            raise Fatal("systemd-journald did not restart; memory-only logging is not in effect")
        # Rootless containers often cannot restart journald; counted as a
        # weaker platform (refused without --allow-weaker).
        state["volatile_logs"] = "unverified"
        warn("journald could not be restarted in this container: memory-only logging unverified")
        return
    state["volatile_logs"] = True
    # Logs written to disk before onionlab stay unless explicitly purged.
    old = _dir_size(PERSISTENT_JOURNAL) if os.path.isdir(PERSISTENT_JOURNAL) else 0
    if old and purge_old:
        for entry in os.listdir(PERSISTENT_JOURNAL):
            path = os.path.join(PERSISTENT_JOURNAL, entry)
            if os.path.islink(path):
                os.unlink(path)
            elif os.path.isdir(path):
                shutil.rmtree(path)
            else:
                os.unlink(path)
        ok("deleted %d MB of older on-disk system logs" % (old // 1000000))
    elif old:
        warn("%d MB of system logs written before onionlab remain on disk in %s; add "
             "--purge-old-logs to delete them" % (max(1, old // 1000000), PERSISTENT_JOURNAL))
    ok("system logs kept in memory only (2 days, 64 MB)")


def apply_resolver(services, state: dict) -> None:
    """Switch off systemd-resolved's LLMNR and mDNS listeners (always: they
    serve nothing an onion service needs and announce the hostname)."""
    if services.kind != "systemd" or run(["systemctl", "is-active", "--quiet",
                                           "systemd-resolved"], check=False).returncode != 0:
        return
    write_file(RESOLVED_PATH, "# onionlab: no LLMNR or multicast DNS (public listeners that "
               "announce the hostname)\n[Resolve]\nLLMNR=no\nMulticastDNS=no\n", 0o644)
    if run(["systemctl", "restart", "systemd-resolved"], check=False).returncode != 0:
        raise Fatal("systemd-resolved did not restart after switching off LLMNR/mDNS")
    from . import host
    import time
    for _ in range(10):
        left = [s for s in host.public_listeners() + host.public_udp_listeners(set())
                if host.stock_resolver_listener(s)]
        if not left:
            break
        time.sleep(1)
    else:
        raise Fatal("systemd-resolved still listens on %s after LLMNR/mDNS were switched off"
                    % ", ".join(str(s["port"]) for s in left))
    state["resolver_multicast_off"] = True
    ok("name resolver: LLMNR and multicast DNS off (no public listeners)")


def remove(services, state: dict) -> None:
    # Put back the values the system had before onionlab (live), so nothing
    # waits for a reboot.
    for key, value in (state.get("sysctl_prior") or {}).items():
        try:
            with open(_sysctl_path(key), "w") as fh:
                fh.write(value)
        except OSError:
            pass
    state.pop("sysctl_prior", None)
    removed = False
    for path in (SYSCTL_PATH, COREDUMP_PATH, JOURNALD_PATH) + OLD_PATHS:
        if os.path.exists(path):
            os.unlink(path)
            removed = True
    if removed and services.kind == "systemd":
        run(["systemctl", "restart", "systemd-journald"], check=False)
    if os.path.exists(RESOLVED_PATH):
        os.unlink(RESOLVED_PATH)
        removed = True
        if services.kind == "systemd":
            run(["systemctl", "try-restart", "systemd-resolved"], check=False)
    state.pop("resolver_multicast_off", None)
    state.pop("kernel_hardening", None)
    state.pop("volatile_logs", None)
    if removed:
        info("kernel/log hardening files removed (kernel values return to defaults at reboot)")


def apply(settings, services, state: dict, purge_old: bool = False) -> None:
    for path in OLD_PATHS:           # names used by earlier versions
        if os.path.exists(path):
            os.unlink(path)
    if settings.host("kernel_hardening"):
        apply_kernel(services, state)
    else:
        for path in (SYSCTL_PATH, COREDUMP_PATH):
            if os.path.exists(path):
                os.unlink(path)
        # Switched off later: put the previous live values back now.
        for key, value in (state.pop("sysctl_prior", None) or {}).items():
            try:
                with open(_sysctl_path(key), "w") as fh:
                    fh.write(value)
            except OSError:
                pass
        state.pop("kernel_hardening", None)
    if settings.host("volatile_logs"):
        apply_logs(services, state, purge_old)
    elif os.path.exists(JOURNALD_PATH):
        os.unlink(JOURNALD_PATH)
        run(["systemctl", "restart", "systemd-journald"], check=False)
        state.pop("volatile_logs", None)
    apply_resolver(services, state)


__all__ = ["apply", "remove", "sysctl_mismatches", "Fatal"]
