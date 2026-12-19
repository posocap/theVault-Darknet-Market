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
import hashlib
import fnmatch
import grp
import ipaddress
import os
import pwd
import re
import signal
import tempfile
import socket
import struct

from .common import (APP_RUN_DIR, APP_USER, UPDATE_DIR, NFT_PATH, SSHD_DROPIN, TOR_DATA_DIR, TOR_RUN_DIR, TORRC_PATH, Fatal, Services, in_container, info, ok, restorecon, run,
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
    """inode -> (pid, comm, exe, uid). Needs root to see other users'
    processes. comm is only for display (any process can set it); decisions
    use the executable path and the owning uid."""
    owners = {}
    for fd_dir in glob.glob("/proc/[0-9]*/fd"):
        pid = fd_dir.split("/")[2]
        try:
            with open("/proc/%s/comm" % pid, encoding="utf-8", errors="replace") as fh:
                comm = fh.read().strip()
            try:
                exe = os.readlink("/proc/%s/exe" % pid)
            except OSError:
                exe = ""
            uid = os.stat("/proc/%s" % pid).st_uid
            for fd in os.listdir(fd_dir):
                try:
                    target = os.readlink(os.path.join(fd_dir, fd))
                except OSError:
                    continue
                if target.startswith("socket:["):
                    owners.setdefault(target[8:-1], (int(pid), comm, exe, uid))
        except OSError:
            continue
    return owners


def is_sshd(sock: dict) -> bool:
    """An OpenSSH server process (sshd, or sshd-session/sshd-auth since 9.8),
    judged by its executable and uid, not by its (forgeable) name."""
    return sock.get("uid") == 0 and os.path.basename(sock.get("exe", "")).split(" ")[0] in (
        "sshd", "sshd-session", "sshd-auth")


def is_tor(sock: dict) -> bool:
    return os.path.basename(sock.get("exe", "")).split(" ")[0] == "tor"


def udp_sockets():
    """Yield dicts like tcp_sockets() for bound UDP sockets."""
    owners = _socket_owners()
    for table in ("/proc/net/udp", "/proc/net/udp6"):
        try:
            with open(table, encoding="ascii") as fh:
                next(fh)
                for line in fh:
                    cols = line.split()
                    if cols[3] != "07":          # unconnected (listening)
                        continue
                    ip, port = _decode_addr(cols[1])
                    pid, comm, exe, uid = owners.get(cols[9], (None, "?", "", None))
                    yield {"ip": ip, "port": port, "comm": comm, "pid": pid, "exe": exe,
                           "uid": uid}
        except OSError:
            continue


# DHCP clients and DHCPv6: needed to keep the VPS's own address.
UDP_EXPECTED = {68, 546}


DHCP_CLIENTS = ("dhclient", "dhcpcd", "systemd-networkd", "NetworkManager", "udhcpc",
                "dhcpd6", "wicked", "connmand")


def public_udp_listeners(allowed: set) -> list:
    seen, result = set(), []
    for sock in udp_sockets():
        dhcp = sock["port"] in UDP_EXPECTED and \
            os.path.basename(sock.get("exe", "")).split(" ")[0] in DHCP_CLIENTS
        if is_public(sock["ip"]) and not dhcp \
                and sock["port"] not in allowed and sock["port"] not in seen:
            seen.add(sock["port"])
            result.append(sock)
    return sorted(result, key=lambda s: s["port"])


def tcp_sockets(states=(TCP_LISTEN,)):
    """Yield dicts {ip, port, state, comm, pid, exe, uid} for TCP sockets."""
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
                    pid, comm, exe, uid = owners.get(cols[9], (None, "?", "", None))
                    yield {"ip": ip, "port": port, "state": cols[3], "comm": comm, "pid": pid,
                           "exe": exe, "uid": uid}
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


def stock_resolver_listener(sock: dict) -> bool:
    """systemd-resolved's LLMNR (5355) or mDNS (5353) listener: on by default
    on some images; hardening switches both off (hardening.apply_resolver)."""
    name = (sock.get("comm") or "") + " " + os.path.basename(sock.get("exe") or "")
    return sock.get("port") in (5353, 5355) and "systemd-resolve" in name


def public_listeners() -> list:
    activated = None
    seen, result = set(), []
    for sock in tcp_sockets():
        if sock["pid"] == 1:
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
        if is_sshd(sock) and is_public(sock["ip"]):
            ports.add(sock["port"])
    for sock in public_listeners():   # socket-activated sshd (Ubuntu's ssh.socket)
        if sock["comm"] in ("ssh", "sshd") or sock["comm"].startswith(("ssh@", "sshd@")):
            ports.add(sock["port"])
    conn = _ssh_connection()
    if conn:
        ports.add(conn[1])
    return ports


ADMIN_GROUPS = ("sudo", "wheel", "admin")
PUBKEY_RE = re.compile(r"(?:^|\s)((?:ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-nistp(?:256|384|521)|"
                       r"sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com))\s+"
                       r"([A-Za-z0-9+/]{60,}={0,3})(?:\s|$)")
# Key options under which a key does not give its holder a normal shell.
NOT_A_LOGIN = ("cert-authority", "command=", "from=", "expiry-time=")
# Key type -> signature algorithms sshd must accept for it to work.
KEY_ALGOS = {"ssh-rsa": ("rsa-sha2-512", "rsa-sha2-256", "ssh-rsa")}


def _sudoers_users() -> set:
    """Users granted ALL in sudoers (sudo skips sudoers.d names with '.' or '~')."""
    names = set()
    files = ["/etc/sudoers"]
    try:
        files += [os.path.join("/etc/sudoers.d", n) for n in sorted(os.listdir("/etc/sudoers.d"))
                  if "." not in n and not n.endswith("~")]
    except OSError:
        pass
    for path in files:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    m = re.match(r"^\s*([a-z_][a-z0-9_.-]*)\s+\S+\s*=\s*\(?\s*(ALL|root)\b", line)
                    if m and m.group(1) not in ("Defaults", "Host_Alias", "User_Alias",
                                                "Cmnd_Alias", "Runas_Alias"):
                        names.add(m.group(1))
        except OSError:
            continue
    return names


def admin_users() -> list:
    """root, members of the admin groups (supplementary or primary) and
    users granted ALL in sudoers."""
    names, gids = {"root"}, set()
    for group in ADMIN_GROUPS:
        try:
            gr = grp.getgrnam(group)
        except KeyError:
            continue
        names.update(gr.gr_mem)
        gids.add(gr.gr_gid)
    names.update(pw.pw_name for pw in pwd.getpwall() if pw.pw_gid in gids)
    names.update(_sudoers_users())
    users = []
    for name in sorted(names):
        try:
            users.append(pwd.getpwnam(name))
        except KeyError:
            continue
    return users


def _user_groups(pw) -> set:
    groups = {g.gr_name for g in grp.getgrall() if pw.pw_name in g.gr_mem}
    try:
        groups.add(grp.getgrgid(pw.pw_gid).gr_name)
    except KeyError:
        pass
    return groups


def _locked(name: str) -> bool:
    try:
        with open("/etc/shadow", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                fields = line.split(":")
                if fields[0] == name and len(fields) > 1:
                    return fields[1].startswith("!")
    except OSError:
        pass
    return False


def _first(conf: dict, key: str, default: str = "") -> str:
    return (conf.get(key) or [default])[0]


def account_can_log_in(pw, conf: dict) -> bool:
    """Would sshd let this account in at all (ignoring the key)?"""
    if os.path.basename(pw.pw_shell or "") in ("nologin", "false", ""):
        return False
    if pw.pw_name == "root" and _first(conf, "permitrootlogin", "prohibit-password").lower() in (
            "no", "forced-commands-only"):
        return False
    if _locked(pw.pw_name) and _first(conf, "usepam", "no").lower() != "yes":
        return False                  # without PAM, sshd refuses locked accounts
    groups = _user_groups(pw)

    client = _ssh_connection()

    def matches(patterns, name):
        for p in patterns:
            user, _, host_part = p.partition("@")
            if not fnmatch.fnmatch(name, user):
                continue
            # user@host only proves access from that host: count it only
            # when it matches the address this install runs over.
            if not host_part or (client and fnmatch.fnmatch(client[0], host_part)):
                return True
        return False

    def values(key):
        return [v for line in conf.get(key, []) for v in line.split()]

    def allowed(patterns, name):
        # Err toward refusing: a matching "!pattern" fails the list (as in
        # sshd's pattern lists), whatever else matches.
        if any(p.startswith("!") and fnmatch.fnmatch(name, p[1:].partition("@")[0])
               for p in patterns):
            return False
        return matches([p for p in patterns if not p.startswith("!")], name)
    if matches(values("denyusers"), pw.pw_name):
        return False
    if any(matches(values("denygroups"), g) for g in groups):
        return False
    if values("allowusers") and not allowed(values("allowusers"), pw.pw_name):
        return False
    if values("allowgroups") and not any(allowed(values("allowgroups"), g) for g in groups):
        return False
    return True


def _key_file_safe(path: str, pw) -> bool:
    """sshd's StrictModes (auth_secure_path): the file and each directory up
    to the home directory (or / outside it) must be owned by the user or
    root and not writable by group or others."""
    home = os.path.realpath(pw.pw_dir)
    current = os.path.realpath(path)
    while True:
        try:
            st = os.stat(current)
        except OSError:
            return False
        if st.st_uid not in (0, pw.pw_uid) or st.st_mode & 0o022:
            return False
        if current in (home, "/"):
            return True
        current = os.path.dirname(current)


def _revoked(key: str, conf: dict) -> bool:
    revoked = _first(conf, "revokedkeys", "none")
    if revoked.lower() == "none" or not os.path.exists(revoked):
        return False
    keygen = which("ssh-keygen")
    if not keygen:
        return True                       # cannot check: do not count the key
    with tempfile.NamedTemporaryFile("w", suffix=".pub") as tmp:
        tmp.write(key + "\n")
        tmp.flush()
        out = run([keygen, "-Q", "-f", revoked, tmp.name], check=False)
    return out.returncode != 0 or "REVOKED" in out.stdout


def _key_files(pw, conf: dict) -> list:
    patterns = []
    for value in conf.get("authorizedkeysfile", [".ssh/authorized_keys .ssh/authorized_keys2"]):
        patterns.extend(value.split())
    paths = []
    for pattern in patterns:
        path = pattern.replace("%h", pw.pw_dir).replace("%u", pw.pw_name).replace("%%", "%")
        if not path.startswith("/"):
            path = os.path.join(pw.pw_dir, path)
        paths.append(path)
    return paths


def login_keys(pw, conf: dict) -> list:
    """'type base64' of keys that give this account a normal SSH login:
    not comments, CA lines, forced-command or address-restricted keys, not
    revoked, in files sshd's StrictModes accepts."""
    if _first(conf, "pubkeyauthentication", "yes").lower() == "no":
        return []                       # sshd accepts no keys at all for this account
    strict = _first(conf, "strictmodes", "yes").lower() == "yes"
    keys = []
    for path in _key_files(pw, conf):
        if strict and not _key_file_safe(path, pw):
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                lines = fh.readlines()
        except OSError:
            continue
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            m = PUBKEY_RE.search(line)
            if not m:
                continue
            options = line[:m.start()].lower()
            if any(opt in options for opt in NOT_A_LOGIN):
                continue
            accepted = [a.strip() for line_ in conf.get("pubkeyacceptedalgorithms", [])
                        for a in line_.split(",")]
            if accepted and not any(a in accepted for a in
                                    KEY_ALGOS.get(m.group(1), (m.group(1),))):
                continue                          # sshd would refuse this key type
            key = "%s %s" % (m.group(1), m.group(2))
            if not _revoked(key, conf):
                keys.append(key)
    return keys


def user_conf(user: str, conf: dict):
    """sshd's settings as they apply to ``user`` (Match blocks included),
    from the address this install runs over (else localhost). None when
    sshd cannot say: callers must then not count this account (fail closed)."""
    binary = sshd_binary()
    if not binary:
        return None
    conn = _ssh_connection()
    addr = conn[0] if conn else "127.0.0.1"
    proc = run([binary, "-T", "-C", "user=%s,host=localhost,addr=%s" % (user, addr)],
               check=False)
    if proc.returncode != 0:
        return None
    out: dict = {}
    for line in proc.stdout.splitlines():
        key, _, value = line.partition(" ")
        out.setdefault(key.lower(), []).append(value.strip())
    return out


def admins_with_keys(conf: dict) -> list:
    """Admin accounts that sshd would let in with at least one usable key,
    each judged by the settings that apply to that account.

    Returns [] if keys are supplied by an AuthorizedKeysCommand we cannot
    evaluate (then we must not assume key access exists)."""
    if not conf:
        return []                       # sshd absent or unreadable: nobody counts (fail closed)
    found = []
    for pw in admin_users():
        c = user_conf(pw.pw_name, conf)
        if c is None:
            continue                    # sshd could not evaluate this account
        if any(v.lower() != "none" for v in c.get("authorizedkeyscommand", ["none"])):
            continue
        if account_can_log_in(pw, c) and login_keys(pw, c):
            found.append(pw.pw_name)
    return found


def admin_public_keys() -> list:
    """Keys of administrators who can log in, used to verify signed package
    bundles (the same people who could install by hand). Each account is
    judged by the settings sshd applies to IT (Match blocks included), the
    same way admins_with_keys() decides who may install."""
    if not sshd_binary():
        return []                       # nobody can log in with a key: no signers
    conf = sshd_effective()
    keys = []
    for pw in admin_users():
        c = user_conf(pw.pw_name, conf)
        if not c:
            continue                    # sshd could not evaluate this account
        if any(v.lower() != "none" for v in c.get("authorizedkeyscommand", ["none"])):
            continue                    # keys we cannot see: never trusted as signers
        if not account_can_log_in(pw, c):
            continue
        keys.extend(login_keys(pw, c))
    return list(dict.fromkeys(keys))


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
             "PermitEmptyPasswords no",
             # Never loosen a stricter existing root policy.
             "PermitRootLogin %s" % (_first(conf, "permitrootlogin").lower()
                                     if _first(conf, "permitrootlogin").lower() in
                                     ("no", "forced-commands-only") else "prohibit-password"),
             "X11Forwarding no", "AllowTcpForwarding no", "AllowAgentForwarding no",
             "MaxAuthTries 4", "LoginGraceTime 30"]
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
    # 1. The configuration, as it applies to every admin from here and from
    #    the address this install runs over (Match blocks included).
    addrs = ["127.0.0.1"]
    conn = _ssh_connection()
    if conn:
        addrs.append(conn[0])
    for user in keyed:
        for addr in addrs:
            ctx = run([binary, "-T", "-C", "user=%s,host=localhost,addr=%s" % (user, addr)],
                      check=False)
            eff = {}
            for line in ctx.stdout.splitlines():
                key, _, value = line.partition(" ")
                eff.setdefault(key.lower(), value.strip())
            if ctx.returncode != 0 or eff.get("authenticationmethods") != "publickey" \
                    or eff.get("passwordauthentication") != "no" \
                    or eff.get("kbdinteractiveauthentication", "no") != "no":
                raise Fatal("sshd would still allow non-key logins for %s from %s (an earlier "
                            "file in /etc/ssh/sshd_config.d/ or a Match block wins); remove that "
                            "setting and re-run" % (user, addr))
    # 2. The running daemon itself: ask it which login methods it offers.
    offered = running_sshd_methods(keyed[0])
    if offered is None and which("ssh"):
        raise Fatal("could not ask the running sshd which login methods it offers; key-only "
                    "SSH is not proven (is sshd listening?)")
    if offered is None:
        warn("no ssh client here to ask the running sshd; its configuration was verified "
             "instead (install openssh-client to check the daemon itself)")
    elif offered != {"publickey"}:
        raise Fatal("the running sshd still offers %s; it did not apply the key-only "
                    "configuration (restart it, or check for a second sshd)"
                    % ", ".join(sorted(offered)))
    ok("SSH: key-only login enforced (keys found for: %s)" % ", ".join(keyed))


def _ssh_connection():
    """(client address, server port) of the session this runs in, if it is a
    real sshd session (the variable is only trusted when a matching sshd
    connection exists)."""
    conn = os.environ.get("SSH_CONNECTION", "").split()
    if len(conn) != 4 or not conn[3].isdigit():
        return None
    try:
        ipaddress.ip_address(conn[0])
    except ValueError:
        return None
    port = int(conn[3])
    for sock in tcp_sockets((TCP_ESTABLISHED,)):
        if sock["port"] == port and is_sshd(sock):
            return conn[0], port
    return None


def running_sshd_methods(user: str):
    """The authentication methods the running sshd offers (set), by trying
    the 'none' method against it locally; None if that cannot be done."""
    ssh = which("ssh")
    if not ssh:
        return None
    targets = []
    for sock in tcp_sockets((TCP_LISTEN,)):
        if is_sshd(sock) or sock["pid"] == 1:
            if sock["pid"] != 1 or sock["port"] in ssh_ports():
                ip = sock["ip"]
                host_ip = "127.0.0.1" if (ip.is_unspecified or ip.is_loopback) else str(ip)
                targets.append((host_ip, sock["port"]))
    if not targets:
        targets = [("127.0.0.1", p) for p in sorted(ssh_ports())]
    offered = set()
    for host_ip, port in dict.fromkeys(targets):
        out = run([ssh, "-v", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
                   "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                   "-o", "PreferredAuthentications=none", "-o", "IdentitiesOnly=yes",
                   "-o", "IdentityFile=/dev/null", "-p", str(port),
                   "%s@%s" % (user, host_ip), "true"], check=False, timeout=20)
        for line in (out.stderr or "").splitlines():
            if "Authentications that can continue:" in line:
                offered.update(m.strip() for m in line.split(":", 2)[-1].split(","))
    return offered or None


def unharden_sshd(services: Services) -> None:
    if os.path.exists(SSHD_DROPIN):
        os.unlink(SSHD_DROPIN)
        _reload_sshd(services)


def _reload_sshd(services: Services) -> bool:
    """Reload a running sshd. Socket-activated sshd (Ubuntu's ssh.socket)
    reads the configuration per connection and needs none. True on success."""
    if services.kind == "systemd":
        good, reloaded = True, False
        for unit in ("ssh.service", "sshd.service"):
            if services.is_active(unit):
                reloaded = True
                good = run(["systemctl", "reload", unit], check=False).returncode == 0 and good
        if not reloaded:
            # Not run by a known unit (socket activation needs no reload; a
            # hand-started daemon does): send its listener SIGHUP directly.
            for sock in tcp_sockets((TCP_LISTEN,)):
                if is_sshd(sock) and sock["pid"]:
                    try:
                        os.kill(sock["pid"], signal.SIGHUP)
                    except OSError:
                        good = False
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


def other_tor_processes() -> list:
    """Running tor processes that are not onionlab's own (by executable and
    owner, not name): (pid, user, cmdline)."""
    ours = set()
    for name in ("onionlab-tor", "onionlab-upd"):
        try:
            ours.add(pwd.getpwnam(name).pw_uid)
        except KeyError:
            pass
    found = []
    for proc in glob.glob("/proc/[0-9]*"):
        try:
            exe = os.readlink(proc + "/exe")
            uid = os.stat(proc).st_uid
        except OSError:
            continue
        if os.path.basename(exe).split(" ")[0] != "tor" or uid in ours:
            continue
        try:
            with open(proc + "/cmdline", "rb") as fh:
                cmd = fh.read().replace(b"\0", b" ").decode("utf-8", "replace").strip()
        except OSError:
            cmd = exe
        try:
            user = pwd.getpwuid(uid).pw_name
        except KeyError:
            user = str(uid)
        found.append((int(proc.rsplit("/", 1)[1]), user, cmd[:120]))
    return found


# ======================================================================= relays

def relay_signals() -> list:
    """Evidence that this host runs a public Tor relay."""
    signals = []
    for sock in public_listeners():
        if is_tor(sock):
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
        # Functional ICMP only (PMTU, errors, IPv6 neighbour discovery); the
        # host does NOT answer ping (no echo-request accept -> policy drop).
        "    meta l4proto icmp icmp type { %s } accept" % ICMP4_TYPES,
        "    meta l4proto ipv6-icmp icmpv6 type { %s } accept" % ICMP6_TYPES,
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
    # Only these accounts may send traffic off this machine: root (system
    # tools), tor and the update client, apt's downloader, and the clock.
    # Any other local account - a compromised web app above all - cannot
    # reach the clearnet (which would reveal this server's address).
    egress = sorted({0} | {u for u in (_uid(n) for n in EGRESS_USERS) if u is not None})
    rules += ["  chain output {",
              "    type filter hook output priority filter - 5; policy accept;",
              "    oifname \"lo\" accept"]
    if app_uid is not None:
        # The app talks to tor over a Unix socket: not even loopback IP.
        rules.append("    meta skuid %d reject" % app_uid)
    rules += ["    meta skuid != { %s } reject" % ", ".join(map(str, egress)),
              "  }",
              # Not a router: nothing is forwarded.
              "  chain forward {",
              "    type filter hook forward priority filter - 5; policy drop;",
              "  }"]
    rules += ["}", ""]
    return "\n".join(rules)


EGRESS_USERS = ("onionlab-tor", "onionlab-upd", "_apt", "chrony", "_chrony", "ntp", "ntpsec",
                "systemd-timesync", "systemd-network", "systemd-resolve", "dhcpcd")


def _uid(name: str):
    try:
        return pwd.getpwnam(name).pw_uid
    except KeyError:
        return None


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


def _firewall_digest():
    nft = nft_binary()
    if not nft:
        return None
    out = run([nft, "-s", "list", "table", "inet", "onionlab"], check=False)
    if out.returncode != 0:
        return None
    return hashlib.sha256(out.stdout.encode()).hexdigest()


def firewall_intact(state: dict) -> bool:
    """The table exists AND holds exactly the rules onionlab loaded (not just
    a table of that name)."""
    digest = _firewall_digest()
    return digest is not None and digest == state.get("firewall_digest")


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
    state["firewall_digest"] = _firewall_digest()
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
    # The app's socket directory: tor_t may create/write sockets only in
    # its own runtime type, so the app's socket lives in that type too.
    (APP_RUN_DIR + "(/.*)?", "tor_var_run_t"),
)
# The one rule the standard tor policy lacks: tor_t may connect to the
# web app's Unix socket (the app runs as unconfined_service_t, the domain
# systemd gives a Python service). Common Intermediate Language, loaded
# with semodule (no policy compiler needed on the server).
SELINUX_MODULE = "onionlab"
SELINUX_CIL = "(allow tor_t unconfined_service_t (unix_stream_socket (connectto)))\n"
SELINUX_RELABEL = (TOR_DATA_DIR, TOR_RUN_DIR, TORRC_PATH, UPDATE_DIR, APP_RUN_DIR)


def selinux_unit_values() -> dict:
    """Unit lines that depend on SELinux. With SELinux, tor must enter its
    own tor_t domain (the distribution's tor policy confines it far more
    tightly than any systemd option), and NoNewPrivileges forbids exactly
    that transition, so it is off for tor only; systemd also recreates
    runtime directories with a generic label at every start, so they are
    relabelled first (the "+" runs that step as root)."""
    if not selinux_enabled():
        return {"TOR_NNP": "NoNewPrivileges=yes", "TOR_RELABEL": "", "APP_RELABEL": ""}
    restorecon = which("restorecon") or "/usr/sbin/restorecon"
    return {
        "TOR_NNP": "# SELinux: tor runs confined in its tor_t domain; NoNewPrivileges would\n"
                   "# forbid entering it (init_t -> tor_t has no nnp_transition).\n"
                   "NoNewPrivileges=no",
        "TOR_RELABEL": "ExecStartPre=+%s -R %s %s" % (restorecon, TOR_RUN_DIR, TOR_DATA_DIR),
        "APP_RELABEL": "ExecStartPre=+%s -R %s" % (restorecon, APP_RUN_DIR),
    }


def selinux_relabel() -> None:
    """Apply the file contexts to everything that exists now."""
    if not selinux_enabled():
        return
    for path in SELINUX_RELABEL:
        if os.path.lexists(path):
            restorecon(path, recursive=True)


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
    semodule = which("semodule")
    if not semodule:
        raise Fatal("SELinux is enabled but 'semodule' is unavailable")
    loaded = run([semodule, "-l"], check=False).stdout.split()
    if SELINUX_MODULE not in loaded:
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, SELINUX_MODULE + ".cil")
            with open(path, "w", encoding="ascii") as fh:
                fh.write(SELINUX_CIL)
            proc = run([semodule, "-i", path], check=False)
        if proc.returncode != 0:
            raise Fatal("could not load the SELinux rule that lets tor reach the web app: %s"
                        % (proc.stderr or proc.stdout).strip())
        if SELINUX_MODULE not in run([semodule, "-l"], check=False).stdout.split():
            raise Fatal("the SELinux rule for tor -> web app did not load")
    state["selinux_module"] = SELINUX_MODULE
    selinux_relabel()
    ok("SELinux: tor runs confined (tor_t); its paths are labelled for the standard tor policy")


def selinux_teardown(state: dict) -> None:
    semanage = which("semanage")
    for spec in state.get("selinux_fcontexts", []) if semanage else []:
        run([semanage, "fcontext", "-d", spec], check=False)
    semodule = which("semodule")
    if state.get("selinux_module") and semodule:
        run([semodule, "-r", state["selinux_module"]], check=False)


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

