"""Host hardening and host inspection.

  * socket inventory (pure /proc parsing: works without ss/netstat)
  * relay detection (refuse to co-host an onion service with a public relay)
  * firewall: one self-contained nftables table, default-deny inbound
  * sshd hardening via a validated drop-in, only when it cannot lock you out
  * time synchronisation (tor needs a correct clock)
  * SELinux file contexts for the dedicated tor instance
"""

from __future__ import annotations

import glob
import grp
import ipaddress
import os
import pwd
import re
import socket
import struct

from .common import (APP_USER, UPDATE_DIR, NFT_PATH, SSHD_DROPIN, TOR_DATA_DIR, TOR_RUN_DIR, TORRC_PATH, Fatal, Services, in_container, info, ok, restorecon, run,
                     selinux_enabled, warn, which, write_file)

# ======================================================================= sockets

TCP_LISTEN, TCP_ESTABLISHED = "0A", "01"


def _decode_addr(hex_addr: str):
    ip_hex, port_hex = hex_addr.split(":")
    raw = bytes.fromhex(ip_hex)
    if len(raw) == 4:
        ip = ipaddress.IPv4Address(struct.pack("<I", struct.unpack(">I", raw)[0]))
    else:
        words = struct.unpack(">4I", raw)
        ip = ipaddress.IPv6Address(b"".join(struct.pack("<I", w) for w in words))
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
    return ip, int(port_hex, 16)


def _socket_owners() -> dict:
    """inode -> (pid, comm). Needs root to see other users' processes."""
    owners = {}
    for fd_dir in glob.glob("/proc/[0-9]*/fd"):
        pid = fd_dir.split("/")[2]
        try:
            with open("/proc/%s/comm" % pid, encoding="utf-8", errors="replace") as fh:
                comm = fh.read().strip()
            for fd in os.listdir(fd_dir):
                try:
                    target = os.readlink(os.path.join(fd_dir, fd))
                except OSError:
                    continue
                if target.startswith("socket:["):
                    owners.setdefault(target[8:-1], (int(pid), comm))
        except OSError:
            continue
    return owners


def tcp_sockets(states=(TCP_LISTEN,)):
    """Yield dicts {ip, port, state, comm, pid} for TCP sockets in ``states``."""
    owners = _socket_owners()
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(table, encoding="ascii") as fh:
                next(fh)
                for line in fh:
                    cols = line.split()
                    if cols[3] not in states:
                        continue
                    ip, port = _decode_addr(cols[1])
                    pid, comm = owners.get(cols[9], (None, "?"))
                    yield {"ip": ip, "port": port, "state": cols[3], "comm": comm, "pid": pid}
        except OSError:
            continue


def is_public(ip) -> bool:
    return not ip.is_loopback


def _socket_units() -> dict:
    """port -> activated service name, for systemd socket-activated listeners
    (e.g. Ubuntu's ssh.socket, where PID 1 owns the listening socket)."""
    if not os.path.isdir("/run/systemd/system"):
        return {}
    out = run(["systemctl", "list-sockets", "--all", "--no-legend", "--full"], check=False).stdout
    ports = {}
    for line in out.splitlines():
        cols = line.split()
        if len(cols) >= 3:
            match = re.search(r":(\d+)$", cols[0])
            if match:
                ports[int(match.group(1))] = cols[2].split(",")[0]
    return ports


def public_listeners() -> list:
    activated = None
    seen, result = set(), []
    for sock in tcp_sockets():
        if sock["comm"] == "systemd" and sock["pid"] == 1:
            if activated is None:
                activated = _socket_units()
            sock["comm"] = activated.get(sock["port"], "systemd").replace(".service", "")
        if is_public(sock["ip"]):
            key = (sock["port"], sock["comm"])
            if key not in seen:
                seen.add(key)
                result.append(sock)
    return sorted(result, key=lambda s: s["port"])


# ======================================================================= ssh

def sshd_binary() -> str | None:
    return which("sshd")


def _ensure_privsep_dir() -> None:
    """sshd -T/-t refuse to run without /run/sshd. On socket-activated
    systems (Ubuntu 24.04+) it only exists while a session is running;
    ssh.service creates it the same way (RuntimeDirectory=sshd, 0755)."""
    if not os.path.isdir("/run/sshd"):
        os.makedirs("/run/sshd", mode=0o755, exist_ok=True)


def sshd_effective() -> dict:
    """``sshd -T`` as {key: [values]} (empty if sshd is not installed)."""
    binary = sshd_binary()
    if not binary:
        return {}
    _ensure_privsep_dir()
    proc = run([binary, "-T"], check=False)
    if proc.returncode != 0:
        # sshd -T needs host keys; try with a connection spec for Match blocks
        proc = run([binary, "-T", "-C", "user=root,host=localhost,addr=127.0.0.1"], check=False)
    conf: dict = {}
    for line in proc.stdout.splitlines():
        key, _, value = line.partition(" ")
        conf.setdefault(key.lower(), []).append(value.strip())
    return conf


def ssh_ports() -> set:
    """Every port an admin might be using for SSH right now: sshd's configured
    ports, ports sshd listens on, the local port of live sshd sessions, and
    the port of the session this installer runs in."""
    ports = {int(p) for p in sshd_effective().get("port", []) if p.isdigit()}
    for sock in tcp_sockets((TCP_LISTEN, TCP_ESTABLISHED)):
        if sock["comm"].startswith("sshd") and is_public(sock["ip"]):
            ports.add(sock["port"])
    for sock in public_listeners():   # socket-activated sshd (Ubuntu's ssh.socket)
        if sock["comm"] in ("ssh", "sshd") or sock["comm"].startswith(("ssh@", "sshd@")):
            ports.add(sock["port"])
    conn = os.environ.get("SSH_CONNECTION", "").split()
    if len(conn) == 4 and conn[3].isdigit():
        ports.add(int(conn[3]))
    return ports


def admin_users() -> list:
    names = {"root"}
    for group in ("sudo", "wheel", "admin"):
        try:
            names.update(grp.getgrnam(group).gr_mem)
        except KeyError:
            continue
    users = []
    for name in sorted(names):
        try:
            users.append(pwd.getpwnam(name))
        except KeyError:
            continue
    return users


KEY_LINE_RE = re.compile(r"(^|\s)(ssh-(ed25519|rsa|dss)|ecdsa-sha2-\S+|sk-\S+)\s+[A-Za-z0-9+/=]{40,}")


def admins_with_keys(conf: dict) -> list:
    """Admin accounts that have at least one usable authorized key.

    Returns [] if keys are supplied by an AuthorizedKeysCommand we cannot
    evaluate (then we must not assume key access exists)."""
    if any(v.lower() != "none" for v in conf.get("authorizedkeyscommand", ["none"])):
        return []
    patterns = []
    for value in conf.get("authorizedkeysfile", [".ssh/authorized_keys .ssh/authorized_keys2"]):
        patterns.extend(value.split())
    found = []
    for user in admin_users():
        for pattern in patterns:
            path = pattern.replace("%h", user.pw_dir).replace("%u", user.pw_name).replace("%%", "%")
            if not path.startswith("/"):
                path = os.path.join(user.pw_dir, path)
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    if any(KEY_LINE_RE.search(l) and not l.lstrip().startswith("#") for l in fh):
                        found.append(user.pw_name)
                        break
            except OSError:
                continue
    return found


def admin_public_keys() -> list:
    """'type base64' of every key in the administrators' authorized_keys
    files (as sshd resolves them). Used to verify signed package bundles."""
    conf = sshd_effective() if sshd_binary() else {}
    patterns = []
    for value in conf.get("authorizedkeysfile", [".ssh/authorized_keys .ssh/authorized_keys2"]):
        patterns.extend(value.split())
    keys = []
    for user in admin_users():
        for pattern in patterns:
            path = pattern.replace("%h", user.pw_dir).replace("%u", user.pw_name).replace("%%", "%")
            if not path.startswith("/"):
                path = os.path.join(user.pw_dir, path)
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    lines = fh.readlines()
            except OSError:
                continue
            for line in lines:
                if line.lstrip().startswith("#"):
                    continue
                m = PUBKEY_RE.search(line)
                if m and "cert-authority" not in line[:m.start()]:
                    keys.append("%s %s" % (m.group(1), m.group(2)))
    return list(dict.fromkeys(keys))


PUBKEY_RE = re.compile(r"(?:^|\s)((?:ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-nistp(?:256|384|521)|"
                       r"sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com))\s+"
                       r"([A-Za-z0-9+/]+={0,3})(?:\s|$)")


# Hybrid post-quantum key exchanges, best first. Each pairs a PQ KEM with
# X25519, so a session is safe if EITHER holds ("harvest now, decrypt later").
PQ_KEX = ("mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com")


def pq_kex_supported() -> list:
    """PQ key exchanges this OpenSSH build supports (ssh -Q kex)."""
    ssh = which("ssh")
    if not ssh:
        return []
    offered = set(run([ssh, "-Q", "kex"], check=False).stdout.split())
    return [k for k in PQ_KEX if k in offered]


def harden_sshd(services: Services, state: dict) -> None:
    """Install a validated sshd drop-in: key-only logins, always. preflight()
    has already refused to install unless an administrator has a key."""
    binary = sshd_binary()
    if not binary:
        info("sshd not installed; skipping SSH hardening")
        return
    main_cfg = "/etc/ssh/sshd_config"
    try:
        with open(main_cfg, encoding="utf-8") as fh:
            includes_dropins = bool(re.search(r"^\s*Include\s+/etc/ssh/sshd_config\.d/\*\.conf",
                                              fh.read(), re.M | re.I))
    except OSError:
        includes_dropins = False
    if not includes_dropins:
        raise Fatal("%s does not include sshd_config.d/*.conf, so onionlab cannot enforce "
                    "key-only SSH: add 'Include /etc/ssh/sshd_config.d/*.conf' at its top and "
                    "re-run" % main_cfg)
    conf = sshd_effective()
    keyed = admins_with_keys(conf)
    if not keyed:
        raise Fatal("no administrator has an authorized SSH key; onionlab never allows "
                    "password logins")
    # AuthenticationMethods publickey: even if another file turns passwords
    # back on, sshd accepts nothing but a key.
    lines = ["# Managed by onionlab; removed by 'onionlab uninstall'.",
             "AuthenticationMethods publickey", "PubkeyAuthentication yes",
             "PasswordAuthentication no", "KbdInteractiveAuthentication no",
             "PermitEmptyPasswords no", "PermitRootLogin prohibit-password",
             "X11Forwarding no", "MaxAuthTries 4", "LoginGraceTime 30"]
    pq = pq_kex_supported()
    # '^' moves these to the front of sshd's default list: PQ is preferred,
    # classical exchanges remain for old clients (no lockouts).
    kex_line = ["KexAlgorithms ^" + ",".join(pq)] if pq else []
    for candidate in (lines + kex_line, lines):
        write_file(SSHD_DROPIN, "\n".join(candidate) + "\n", 0o600)
        check = run([binary, "-t"], check=False)
        if check.returncode == 0:
            break
    else:
        os.unlink(SSHD_DROPIN)
        raise Fatal("sshd rejected the key-only drop-in, so key-only SSH cannot be enforced "
                    "(nothing was published): %s" % check.stderr.strip()[-300:])
    effective_kex = sshd_effective().get("kexalgorithms", [""])[0].split(",")
    if pq and effective_kex and effective_kex[0] in PQ_KEX:
        ok("SSH prefers post-quantum hybrid key exchange (%s)" % effective_kex[0])
    elif not pq:
        info("this OpenSSH has no post-quantum key exchange (needs OpenSSH >= 8.5; "
             "9.9+ for ML-KEM); upgrade the OS to get it")
    state["sshd_dropin"] = True
    if not _reload_sshd(services):
        raise Fatal("sshd did not accept a reload; key-only SSH is not in effect")
    effective = sshd_effective()
    methods = effective.get("authenticationmethods", ["?"])[0]
    if methods != "publickey" or effective.get("passwordauthentication", ["?"])[0] != "no":
        raise Fatal("sshd still allows non-key logins (an earlier file in "
                    "/etc/ssh/sshd_config.d/ wins: sshd uses the first value it reads); remove "
                    "that setting and re-run")
    ok("SSH: key-only login enforced (keys found for: %s)" % ", ".join(keyed))


def unharden_sshd(services: Services) -> None:
    if os.path.exists(SSHD_DROPIN):
        os.unlink(SSHD_DROPIN)
        _reload_sshd(services)


def _reload_sshd(services: Services) -> bool:
    """Reload a running sshd. Socket-activated sshd (Ubuntu's ssh.socket)
    reads the configuration per connection and needs none. True on success."""
    if services.kind == "systemd":
        good = True
        for unit in ("ssh.service", "sshd.service"):
            if services.is_active(unit):
                good = run(["systemctl", "reload", unit], check=False).returncode == 0 and good
        return good
    if run(["rc-service", "sshd", "status"], check=False).returncode != 0:
        return True
    return run(["rc-service", "sshd", "reload"], check=False).returncode == 0


# ======================================================================= egress

_EGRESS_PROBE = (
    "import socket\n"
    "s = socket.socket(); s.settimeout(3)\n"
    "try:\n"
    "    s.connect(('192.0.2.1', 9))\n"
    "    print('open')\n"
    "except PermissionError:\n"
    "    print('blocked')\n"
    "except OSError:\n"
    "    print('open')\n")


def egress_block_enforced(python: str) -> bool:
    """Does systemd's IP sandbox actually work here (it needs cgroup BPF)?

    Runs a transient unit with the app's exact IP policy that tries to
    connect to 192.0.2.1 (TEST-NET-1: reserved, no real traffic). An
    enforced policy fails the connect immediately with EPERM.
    """
    proc = run(["systemd-run", "--wait", "--pipe", "--quiet", "--collect",
                "-p", "IPAddressDeny=any", "-p", "IPAddressAllow=localhost",
                python, "-I", "-c", _EGRESS_PROBE], check=False, timeout=60)
    return proc.stdout.strip() == "blocked"


# ======================================================================= relays

def relay_signals() -> list:
    """Evidence that this host runs a public Tor relay."""
    signals = []
    for sock in public_listeners():
        if sock["comm"] == "tor":
            signals.append("a tor process listens publicly on port %d (ORPort/DirPort)" % sock["port"])
    candidates = ["/etc/tor/torrc"] + glob.glob("/etc/tor/torrc.d/*") + glob.glob("/etc/torrc.d/*") \
        + glob.glob("/etc/tor/instances/*/torrc")
    for path in candidates:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    match = re.match(r"^\s*ORPort\s+(\S+)", line, re.I)
                    if match and match.group(1) not in ("0", "auto0"):
                        signals.append("%s configures ORPort %s" % (path, match.group(1)))
        except OSError:
            continue
    return signals


# ======================================================================= firewall

ICMP4_TYPES = "destination-unreachable, time-exceeded, parameter-problem"
ICMP6_TYPES = ("destination-unreachable, packet-too-big, time-exceeded, parameter-problem, "
               "nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, mld-listener-query")


def parse_port_spec(spec: str) -> tuple:
    """'443' / '443/tcp' / '51820/udp' -> (port, proto)."""
    port, _, proto = spec.strip().lower().partition("/")
    proto = proto or "tcp"
    if not port.isdigit() or not 1 <= int(port) <= 65535 or proto not in ("tcp", "udp"):
        raise Fatal("invalid port %r (expected PORT or PORT/tcp or PORT/udp)" % spec)
    return int(port), proto


def render_firewall(ssh: set, allowed: list) -> str:
    tcp = sorted(ssh | {p for p, proto in allowed if proto == "tcp"})
    udp = sorted({p for p, proto in allowed if proto == "udp"})
    rules = [
        "#!/usr/sbin/nft -f",
        "# Generated by onionlab. A self-contained table: it never touches other",
        "# rulesets (firewalld, ufw, docker). Inbound default-deny; outbound open",
        "# (tor must reach relays on arbitrary ports).",
        "table inet onionlab {}",
        "delete table inet onionlab",
        "table inet onionlab {",
        "  chain input {",
        "    type filter hook input priority filter - 5; policy drop;",
        "    ct state established,related accept",
        "    ct state invalid drop",
        "    iifname \"lo\" accept",
        "    meta l4proto icmp icmp type { %s } accept" % ICMP4_TYPES,
        "    icmp type echo-request limit rate 5/second accept",
        "    meta l4proto ipv6-icmp icmpv6 type { %s } accept" % ICMP6_TYPES,
        "    icmpv6 type echo-request limit rate 5/second accept",
        "    # DHCP replies are not conntrack-related to the broadcast request:",
        "    # without these a DHCP-configured VPS loses its address on renewal.",
        "    udp sport 67 udp dport 68 accept",
        "    ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept",
    ]
    if tcp:
        rules.append("    tcp dport { %s } ct state new accept" % ", ".join(map(str, tcp)))
    if udp:
        rules.append("    udp dport { %s } accept" % ", ".join(map(str, udp)))
    rules.append("  }")
    try:
        app_uid = pwd.getpwnam(APP_USER).pw_uid
    except KeyError:
        app_uid = None
    if app_uid is not None:
        # The web app talks to tor over a Unix socket and needs no IP at all:
        # even compromised, it cannot reach the clearnet (which would reveal
        # this server's address) or local services. Enforced here for every
        # init system, in addition to systemd's PrivateNetwork.
        rules += ["  chain output {",
                  "    type filter hook output priority filter - 5; policy accept;",
                  "    meta skuid %d reject" % app_uid,
                  "  }"]
    rules += ["}", ""]
    return "\n".join(rules)


def nft_binary() -> str | None:
    return which("nft")


def firewall_supported() -> bool:
    nft = nft_binary()
    if not nft:
        return False
    probe = "table inet onionlab_probe {}\ndelete table inet onionlab_probe\n"
    return run([nft, "-c", "-f", "-"], check=False, input_text=probe).returncode == 0


def firewall_loaded() -> bool:
    nft = nft_binary()
    return bool(nft) and run([nft, "list", "table", "inet", "onionlab"], check=False).returncode == 0


def apply_firewall(services: Services, ssh: set, allowed: list, state: dict) -> None:
    nft = nft_binary()
    if not nft or not firewall_supported():
        warn("this kernel/container does not allow nftables rules (common on OpenVZ/LXC VPS); "
             "firewall NOT applied — use your provider's firewall to block inbound traffic")
        state["firewall"] = "unsupported"
        return
    ruleset = render_firewall(ssh, allowed)
    write_file(NFT_PATH, ruleset, 0o600)
    check = run([nft, "-c", "-f", NFT_PATH], check=False)
    if check.returncode != 0:
        raise Fatal("nftables rejected the generated ruleset: %s" % check.stderr.strip())
    run([nft, "-f", NFT_PATH])
    state["firewall"] = "applied"
    ok("firewall active: inbound default-deny; open TCP: %s%s"
       % (", ".join(map(str, sorted(ssh | {p for p, t in allowed if t == "tcp"}))) or "none",
          "; open UDP: " + ", ".join(str(p) for p, t in allowed if t == "udp")
          if any(t == "udp" for _p, t in allowed) else ""))


def remove_firewall() -> None:
    nft = nft_binary()
    if nft and firewall_loaded():
        run([nft, "delete", "table", "inet", "onionlab"], check=False)


# ======================================================================= time

TIME_SERVICES = ("chronyd", "chrony", "systemd-timesyncd", "ntpd", "ntp", "ntpsec", "openntpd",
                 "qubes-sync-time.timer")  # Qubes OS VMs take their clock from dom0


def time_synced(services: Services) -> bool | None:
    """True/False if known; None if it cannot be determined."""
    if which("timedatectl") and services.kind == "systemd":
        out = run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], check=False).stdout
        if out.strip() in ("yes", "no"):
            return out.strip() == "yes"
    return None


def time_service_active(services: Services) -> bool:
    return any(services.is_active(name) for name in TIME_SERVICES)


def ensure_time_sync(services: Services, packages, state: dict) -> None:
    if in_container():
        info("container detected: the host manages the clock")
        return
    if time_service_active(services) or time_synced(services):
        return
    info("no time synchronisation service running; tor needs an accurate clock — enabling chrony")
    packages.install(["chrony"])
    for name in ("chronyd", "chrony"):
        if services.exists(name + ".service" if services.kind == "systemd" else name):
            services.enable(name + ".service" if services.kind == "systemd" else name, now=True)
            state["enabled_time_service"] = name
            ok("time synchronisation enabled (%s)" % name)
            return
    warn("could not enable a time synchronisation service; ensure the clock stays accurate")


# ======================================================================= SELinux

SELINUX_CONTEXTS = (
    (TOR_DATA_DIR + "(/.*)?", "tor_var_lib_t"),
    (TOR_RUN_DIR + "(/.*)?", "tor_var_run_t"),
    (TORRC_PATH, "tor_etc_t"),
    (UPDATE_DIR + "(/.*)?", "tor_var_lib_t"),
)


def selinux_setup(packages, state: dict) -> None:
    """Label our tor instance's paths like the distro tor's own, so the
    standard tor_t policy applies unchanged (no custom policy module)."""
    if not selinux_enabled():
        return
    if not which("semanage"):
        packages.install(["semanage"])
    semanage = which("semanage")
    if not semanage:
        raise Fatal("SELinux is enabled but 'semanage' is unavailable")
    existing = run([semanage, "fcontext", "-l", "-C"], check=False).stdout
    for spec, setype in SELINUX_CONTEXTS:
        if spec in existing:
            run([semanage, "fcontext", "-m", "-t", setype, spec])
        else:
            run([semanage, "fcontext", "-a", "-t", setype, spec])
    state["selinux_fcontexts"] = [spec for spec, _ in SELINUX_CONTEXTS]
    for path in (TOR_DATA_DIR, TORRC_PATH, UPDATE_DIR):
        if os.path.exists(path):
            restorecon(path, recursive=True)
    ok("SELinux: tor instance paths labelled for the standard tor policy")


def selinux_teardown(state: dict) -> None:
    semanage = which("semanage")
    if not semanage:
        return
    for spec in state.get("selinux_fcontexts", []):
        run([semanage, "fcontext", "-d", spec], check=False)


def unused_port_check(port: int) -> str | None:
    """Return the owning process name if ``port`` is in use on loopback/any."""
    for sock in tcp_sockets():
        if sock["port"] == port:
            return sock["comm"]
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # SO_REUSEADDR: ignore TIME_WAIT leftovers (e.g. an app just stopped);
    # Linux still refuses the bind if anything actually listens there.
    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        probe.bind(("127.0.0.1", port))
    except OSError:
        return "unknown"
    finally:
        probe.close()
    return None

