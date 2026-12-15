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
"""

from __future__ import annotations

import os

from .common import Fatal, info, ok, run, warn, write_file

SYSCTL_PATH = "/etc/sysctl.d/90-onionlab.conf"
COREDUMP_PATH = "/etc/systemd/coredump.conf.d/50-onionlab.conf"
JOURNALD_PATH = "/etc/systemd/journald.conf.d/50-onionlab.conf"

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
    """Keys that exist here but do not hold our value (for status)."""
    bad = []
    for key, want in SYSCTL.items():
        try:
            with open(_sysctl_path(key)) as fh:
                have = fh.read().split()
        except OSError:
            continue
        if have != want.split():
            bad.append("%s=%s" % (key, " ".join(have)))
    return bad


def apply_kernel(services, state: dict) -> None:
    text = ["# onionlab kernel hardening (removed by 'onionlab uninstall')"]
    text += ["%s = %s" % kv for kv in SYSCTL.items()]
    write_file(SYSCTL_PATH, "\n".join(text) + "\n", 0o644)
    # Apply now without depending on the sysctl binary (minimal images may
    # lack procps); the drop-in applies them at every boot. Keys this kernel
    # lacks are skipped; some are read-only in containers.
    for key, value in SYSCTL.items():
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


def apply_logs(services, state: dict) -> None:
    if services.kind != "systemd":
        info("volatile_logs: not a systemd system; configure syslog retention yourself")
        return
    write_file(JOURNALD_PATH, "# onionlab: logs in memory only, short retention\n"
               "[Journal]\nStorage=volatile\nRuntimeMaxUse=64M\nMaxRetentionSec=2day\n"
               "ForwardToSyslog=no\n", 0o644)
    run(["systemctl", "restart", "systemd-journald"], check=False)
    state["volatile_logs"] = True
    ok("system logs kept in memory only (2 days, 64 MB)")


def remove(services, state: dict) -> None:
    removed = False
    for path in (SYSCTL_PATH, COREDUMP_PATH, JOURNALD_PATH):
        if os.path.exists(path):
            os.unlink(path)
            removed = True
    if removed and services.kind == "systemd":
        run(["systemctl", "restart", "systemd-journald"], check=False)
        run(["sysctl", "-q", "--system"], check=False)
    state.pop("kernel_hardening", None)
    state.pop("volatile_logs", None)
    if removed:
        info("kernel/log hardening files removed (kernel values return to defaults at reboot)")


def apply(settings, services, state: dict) -> None:
    if settings.host("kernel_hardening"):
        apply_kernel(services, state)
    else:
        for path in (SYSCTL_PATH, COREDUMP_PATH):
            if os.path.exists(path):
                os.unlink(path)
        state.pop("kernel_hardening", None)
    if settings.host("volatile_logs"):
        apply_logs(services, state)
    elif os.path.exists(JOURNALD_PATH):
        os.unlink(JOURNALD_PATH)
        run(["systemctl", "restart", "systemd-journald"], check=False)
        state.pop("volatile_logs", None)


__all__ = ["apply", "remove", "sysctl_mismatches", "Fatal"]
