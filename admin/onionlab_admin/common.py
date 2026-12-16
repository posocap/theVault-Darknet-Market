"""Shared paths, logging, process helpers, file helpers, distro and init detection."""

from __future__ import annotations

import datetime
import grp
import json
import contextlib
import fcntl
import os
import re
import pwd
import shutil
import signal
import subprocess
import tempfile
import sys

# ---------------------------------------------------------------- layout
LIB_DIR = "/usr/local/lib/onionlab"
CLI_PATH = "/usr/local/sbin/onionlab"
ETC_DIR = "/etc/onionlab"
CONFIG_PATH = ETC_DIR + "/onionlab.ini"     # root only (bridge lines)
APP_CONFIG_PATH = ETC_DIR + "/app.ini"     # what the web app may read
TORRC_PATH = ETC_DIR + "/torrc"
NFT_PATH = ETC_DIR + "/firewall.nft"
STATE_DIR = "/var/lib/onionlab"              # root-only admin state
STATE_PATH = STATE_DIR + "/state.json"
WATCHDOG_STATE_PATH = STATE_DIR + "/watchdog.json"
LOG_DIR = "/run/onionlab-log"                # RAM only: gone at reboot
LOG_PATH = LOG_DIR + "/admin.log"
TOR_DATA_DIR = "/var/lib/onionlab-tor"
HS_DIR = TOR_DATA_DIR + "/hs"
CLIENTS_DIR = HS_DIR + "/authorized_clients"
TOR_RUN_DIR = "/run/onionlab-tor"
CONTROL_SOCKET = TOR_RUN_DIR + "/control"
COOKIE_PATH = TOR_RUN_DIR + "/control.authcookie"
APP_DATA_DIR = "/var/lib/onionlab-app"
APP_RUN_DIR = "/run/onionlab-app"
APP_SOCKET = APP_RUN_DIR + "/http.sock"   # tor -> app; no TCP listener
WEB_GROUP = "onionlab-web"                # may connect to APP_SOCKET: tor only
SSHD_DROPIN = "/etc/ssh/sshd_config.d/10-onionlab-hardening.conf"

TOR_USER = "onionlab-tor"
APP_USER = "onionlab-app"
UPDATE_USER = "onionlab-upd"                  # the update-only tor client
UPDATE_DIR = "/var/lib/onionlab-update"

UNIT_TOR = "onionlab-tor.service"
UNIT_APP = "onionlab-app.service"
UNIT_FIREWALL = "onionlab-firewall.service"
UNIT_WATCHDOG = "onionlab-watchdog.service"
TIMER_WATCHDOG = "onionlab-watchdog.timer"
UNIT_UPDATE = "onionlab-update.service"
TIMER_UPDATE = "onionlab-update.timer"
SYSTEMD_UNITS = (UNIT_TOR, UNIT_APP, UNIT_FIREWALL, UNIT_WATCHDOG, TIMER_WATCHDOG,
                 UNIT_UPDATE, TIMER_UPDATE)
OPENRC_SERVICES = ("onionlab-tor", "onionlab-app", "onionlab-firewall")
OPENRC_PERIODIC = {"/etc/periodic/15min/onionlab-watchdog": "check --heal --quiet",
                   "/etc/periodic/daily/onionlab-update": "update --auto --quiet"}

PACKAGE_DIR = os.path.dirname(os.path.abspath(__file__))


class Fatal(Exception):
    """A user-facing error: printed without a traceback, exit code 1."""


# ---------------------------------------------------------------- output
_ONION_RE = re.compile(r"\b[a-z2-7]{56}\.onion\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_RE = re.compile(r"(?<![\w:])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:])")
_BRIDGE_FPR_RE = re.compile(r"\b[0-9A-F]{40}\b")


def redact(msg: str) -> str:
    """What goes into the admin log never holds the onion address, IP
    addresses or bridge fingerprints (the terminal still shows them)."""
    msg = _ONION_RE.sub("<onion>", msg)
    msg = _BRIDGE_FPR_RE.sub("<fingerprint>", msg)
    msg = _IPV4_RE.sub(lambda m: m.group(0) if m.group(0).startswith("127.") else "<ip>", msg)
    return _IPV6_RE.sub("<ip6>", msg)


class Output:
    quiet = False
    color = sys.stdout.isatty()

    @classmethod
    def _log_file(cls, level: str, msg: str) -> None:
        msg = redact(msg)
        if os.geteuid() != 0:
            return
        if os.path.islink(LOG_DIR) or not os.path.isdir(LOG_DIR):   # made by cli.main()
            return
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        try:
            fd = os.open(LOG_PATH, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            if os.fstat(fd).st_size > 1 << 20:
                # Keep only recent history (last 256 KiB, whole lines).
                os.lseek(fd, -(256 << 10), os.SEEK_END)
                tail = os.read(fd, 256 << 10)
                tail = tail[tail.find(b"\n") + 1:]
                os.ftruncate(fd, 0)
                os.write(fd, tail)
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write("%s %s %s\n" % (stamp, level, msg))
        except OSError:
            pass

    @classmethod
    def _emit(cls, tag: str, code: str, msg: str, force: bool = False, stream=None) -> None:
        if cls.quiet and not force:
            return
        stream = stream or sys.stdout
        prefix = ("\033[%sm%s\033[0m" % (code, tag)) if cls.color else tag
        print("%s %s" % (prefix, msg), file=stream, flush=True)


def info(msg: str) -> None:
    Output._log_file("INFO", msg)
    Output._emit("[onionlab]", "1;35", msg)


def ok(msg: str) -> None:
    Output._log_file("OK", msg)
    Output._emit("[  ok  ]", "32", msg)


def warn(msg: str) -> None:
    Output._log_file("WARN", msg)
    Output._emit("[ warn ]", "33", msg, force=True, stream=sys.stderr)


def error(msg: str) -> None:
    Output._log_file("ERROR", msg)
    Output._emit("[ FAIL ]", "31", msg, force=True, stream=sys.stderr)


# ---------------------------------------------------------------- processes
def which(name: str) -> str | None:
    return shutil.which(name, path=SAFE_PATH)


PROXY_VARS = ("http_proxy", "https_proxy", "ftp_proxy", "all_proxy", "no_proxy")
# System directories first: a binary in /usr/local never shadows one the
# distribution ships.
SAFE_PATH = "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin"


def clean_env() -> dict:
    """The environment for every command: a fixed system PATH, the C locale,
    and no inherited proxy settings (an ambient proxy would silently route
    traffic; the update path sets its Tor proxy explicitly)."""
    # An allow-list: nothing else from the caller's environment (proxies,
    # OPENSSL_CONF, TMPDIR, SSH_AUTH_SOCK, LD_*, ...) reaches root's commands.
    env = {k: os.environ[k] for k in ("TERM",) if k in os.environ}
    env.update(PATH=SAFE_PATH, LC_ALL="C", LANG="C", HOME="/root")
    return env


def run(cmd, check: bool = True, capture: bool = True, timeout: float | None = 600,
        env: dict | None = None, input_text: str | None = None,
        as_user: str | None = None, as_group: str | None = None) -> subprocess.CompletedProcess:
    """Run a command (list form only — never a shell). Logs failures.

    ``as_user`` drops to that user (and its primary group, no supplementary
    groups) for the child only.
    """
    full_env = clean_env()
    if env:
        full_env.update(env)
    extra = {}
    if as_user:
        gid = grp.getgrnam(as_group).gr_gid if as_group else pwd.getpwnam(as_user).pw_gid
        extra = {"user": as_user, "group": gid,
                 "extra_groups": [], "cwd": "/"}
        full_env["HOME"] = pwd.getpwnam(as_user).pw_dir or "/"
    try:
        # Own process group, so a timeout kills everything it started.
        child = subprocess.Popen(cmd, stdout=subprocess.PIPE if capture else None,
                                 stderr=subprocess.PIPE if capture else None,
                                 stdin=subprocess.PIPE if input_text is not None else
                                 subprocess.DEVNULL, text=True, env=full_env,
                                 start_new_session=True, **extra)
    except FileNotFoundError:
        if check:
            raise Fatal("command not found: %s" % cmd[0])
        return subprocess.CompletedProcess(cmd, 127, "", "not found")
    try:
        out, err = child.communicate(input_text, timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except OSError:
            pass
        child.communicate()
        if check:
            raise Fatal("command timed out after %ss: %s" % (timeout, " ".join(cmd)))
        return subprocess.CompletedProcess(cmd, 124, "", "timeout")
    proc = subprocess.CompletedProcess(cmd, child.returncode, out or "", err or "")
    if proc.returncode != 0:
        Output._log_file("CMD", "exit %d: %s :: %s" % (proc.returncode, " ".join(cmd),
                                                       (proc.stderr or "").strip()[-2000:]))
        if check:
            detail = (proc.stderr or proc.stdout or "").strip().splitlines()[-5:]
            raise Fatal("command failed (exit %d): %s\n    %s"
                        % (proc.returncode, " ".join(cmd), "\n    ".join(detail)))
    return proc


def quiet_ok(cmd) -> bool:
    return run(cmd, check=False).returncode == 0


# ---------------------------------------------------------------- files
def write_file(path: str, content, mode: int = 0o644, owner: str | None = None,
               group: str | None = None) -> bool:
    """Atomically write ``content`` (str or bytes); return True if it changed."""
    data = content.encode("utf-8") if isinstance(content, str) else content
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as fh:
            unchanged = fh.read(len(data) + 1) == data
    except OSError:
        unchanged = False
    os.makedirs(os.path.dirname(path), exist_ok=True)
    # Unpredictable name, created exclusively (O_EXCL): no pre-planted file
    # or hard link can be written through, even in a directory another
    # account can write to.
    fd, tmp = tempfile.mkstemp(prefix=".%s." % os.path.basename(path),
                               dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        if owner or group:
            os.chown(tmp, uid(owner) if owner else -1, gid(group) if group else -1)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    restorecon(path)
    return not unchanged


def ensure_dir(path: str, mode: int, owner: str = "root", group: str | None = None) -> None:
    """Create/fix a directory's mode and ownership; refuse symlinks (root must
    never be tricked into chmod/chown-ing an attacker-chosen target)."""
    if os.path.islink(path):
        raise Fatal("%s is a symlink; refusing to use it" % path)
    os.makedirs(path, mode=mode, exist_ok=True)
    if not os.path.isdir(path):
        raise Fatal("%s exists and is not a directory" % path)
    os.chown(path, uid(owner), gid(group or owner))
    os.chmod(path, mode)


def chown_tree(path: str, owner: str | None) -> None:
    """Recursively re-own ``path`` (owner None = root). Never follows symlinks."""
    u, g = (uid(owner), gid(owner)) if owner else (0, 0)
    if not os.path.isdir(path) or os.path.islink(path):
        return
    os.chown(path, u, g)
    for root, dirs, files in os.walk(path):
        for name in dirs + files:
            os.chown(os.path.join(root, name), u, g, follow_symlinks=False)


def remove_path(path: str) -> None:
    if os.path.islink(path) or os.path.isfile(path):
        os.unlink(path)
    elif os.path.isdir(path):
        shutil.rmtree(path)


def uid(name: str) -> int:
    return pwd.getpwnam(name).pw_uid


def gid(name: str) -> int:
    return grp.getgrnam(name).gr_gid


def user_exists(name: str) -> bool:
    try:
        pwd.getpwnam(name)
        return True
    except KeyError:
        return False


def restorecon(path: str, recursive: bool = False) -> None:
    if selinux_enabled() and which("restorecon"):
        run(["restorecon"] + (["-R"] if recursive else []) + [path], check=False)


_selinux: bool | None = None


def selinux_enabled() -> bool:
    global _selinux
    if _selinux is None:
        # The kernel's own view (a tool may be missing or a stray binary):
        # SELinux is enabled when selinuxfs is mounted with an enforce file.
        _selinux = os.path.exists("/sys/fs/selinux/enforce")
    return _selinux


# ---------------------------------------------------------------- state
def load_state() -> dict:
    try:
        with open(STATE_PATH, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def save_state(state: dict) -> None:
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    write_file(STATE_PATH, json.dumps(state, indent=2, sort_keys=True) + "\n", 0o600)


# ---------------------------------------------------------------- distro
class Distro:
    """Package-manager family + identity from /etc/os-release."""

    FAMILY_BY_ID = {
        "debian": "deb", "ubuntu": "deb", "raspbian": "deb", "linuxmint": "deb", "pop": "deb",
        "kali": "deb", "devuan": "deb",
        "fedora": "rpm", "rhel": "rpm", "centos": "rpm", "rocky": "rpm", "almalinux": "rpm",
        "ol": "rpm", "nobara": "rpm",
        "arch": "pac", "manjaro": "pac", "endeavouros": "pac", "cachyos": "pac", "artix": "pac",
        "opensuse-leap": "suse", "opensuse-tumbleweed": "suse", "opensuse": "suse",
        "sles": "suse", "opensuse-slowroll": "suse",
        "alpine": "apk",
    }

    def __init__(self, os_release: str = "/etc/os-release"):
        self.fields = {}
        try:
            with open(os_release, encoding="utf-8") as fh:
                for line in fh:
                    key, sep, value = line.strip().partition("=")
                    if sep:
                        self.fields[key] = value.strip().strip('"').strip("'")
        except OSError:
            raise Fatal("cannot read /etc/os-release; unsupported system")
        self.id = self.fields.get("ID", "unknown").lower()
        self.like = self.fields.get("ID_LIKE", "").lower().split()
        self.pretty = self.fields.get("PRETTY_NAME", self.id)
        self.family = self.FAMILY_BY_ID.get(self.id)
        if self.family is None:
            for candidate in self.like:
                # A distribution that is only "fedora-like" (e.g. Mageia,
                # which has its own repositories) is not assumed compatible.
                if candidate in self.FAMILY_BY_ID and candidate != "fedora":
                    self.family = self.FAMILY_BY_ID[candidate]
                    break
        self.is_fedora = self.id == "fedora"
        self.is_el = self.id in ("rhel", "centos", "rocky", "almalinux", "ol") or (
            self.family == "rpm" and any(c in ("rhel", "centos") for c in self.like))

    @property
    def codename(self) -> str:
        # Ubuntu derivatives (Mint, Pop!) carry their base in UBUNTU_CODENAME.
        return (self.fields.get("UBUNTU_CODENAME") or self.fields.get("VERSION_CODENAME") or "").lower()

    @property
    def major_version(self) -> int:
        try:
            return int(self.fields.get("VERSION_ID", "0").split(".")[0])
        except ValueError:
            return 0


def init_system() -> str:
    if os.path.isdir("/run/systemd/system"):
        return "systemd"
    if which("openrc") or which("rc-service"):
        return "openrc"
    return "unknown"


def in_container() -> bool:
    tool = which("systemd-detect-virt")
    if tool:
        return run([tool, "--container", "--quiet"], check=False).returncode == 0
    return os.path.exists("/run/.containerenv") or os.path.exists("/.dockerenv")


# ---------------------------------------------------------------- services
class Services:
    """Thin abstraction over systemd and OpenRC."""

    def __init__(self):
        self.kind = init_system()

    def daemon_reload(self) -> None:
        if self.kind == "systemd":
            run(["systemctl", "daemon-reload"])

    def is_active(self, name: str) -> bool:
        if self.kind == "systemd":
            return quiet_ok(["systemctl", "is-active", "--quiet", name])
        return quiet_ok(["rc-service", name.replace(".service", ""), "status"])

    def is_enabled(self, name: str) -> bool:
        if self.kind == "systemd":
            return quiet_ok(["systemctl", "is-enabled", "--quiet", name])
        short = name.replace(".service", "")
        out = run(["rc-update", "show", "default"], check=False).stdout
        return any(line.split("|")[0].strip() == short for line in out.splitlines())

    def exists(self, name: str) -> bool:
        if self.kind == "systemd":
            out = run(["systemctl", "list-unit-files", "--no-legend", name], check=False).stdout
            return bool(out.strip())
        return os.path.exists("/etc/init.d/" + name.replace(".service", ""))

    def enable(self, name: str, now: bool = False) -> None:
        if self.kind == "systemd":
            run(["systemctl", "enable"] + (["--now"] if now else []) + [name])
        else:
            short = name.replace(".service", "")
            run(["rc-update", "add", short, "default"], check=False)
            if now:
                run(["rc-service", short, "start"], check=False)

    def disable(self, name: str, now: bool = True) -> None:
        if self.kind == "systemd":
            run(["systemctl", "disable"] + (["--now"] if now else []) + [name], check=False)
        else:
            short = name.replace(".service", "")
            if now:
                run(["rc-service", short, "stop"], check=False)
            run(["rc-update", "del", short, "default"], check=False)

    def start(self, name: str) -> None:
        if self.kind == "systemd":
            run(["systemctl", "start", name])
        else:
            run(["rc-service", name.replace(".service", ""), "start"])

    def restart(self, name: str) -> None:
        if self.kind == "systemd":
            run(["systemctl", "restart", name])
        else:
            run(["rc-service", name.replace(".service", ""), "restart"])

    def reload(self, name: str) -> None:
        if self.kind == "systemd":
            run(["systemctl", "reload", name])
        else:
            run(["rc-service", name.replace(".service", ""), "reload"])

    def stop(self, name: str) -> None:
        if self.kind == "systemd":
            run(["systemctl", "stop", name], check=False)
        else:
            run(["rc-service", name.replace(".service", ""), "stop"], check=False)

    def journal(self, name: str, lines: int = 20, since: str | None = None) -> str:
        if self.kind != "systemd":
            return ""
        cmd = ["journalctl", "-u", name, "-n", str(lines), "--no-pager", "-o", "cat"]
        if since:
            cmd += ["--since", since]
        return run(cmd, check=False).stdout


@contextlib.contextmanager
def exclusive(wait: bool):
    """One lock for everything that changes the system (install, update,
    watchdog repairs, key changes, uninstall). Yields False if busy and
    ``wait`` is False. The lock file lives in the root-only state directory
    (writable inside the watchdog's sandbox)."""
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
