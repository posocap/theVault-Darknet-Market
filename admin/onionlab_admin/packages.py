"""Package management per distro family, including the Tor Project repository.

Every package onionlab installs is recorded, so ``onionlab uninstall
--remove-packages`` removes exactly those and nothing that was already there.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import urllib.request

# Never an ambient proxy from the environment.
_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

from .common import Distro, Fatal, info, ok, run, warn, which, write_file

TOR_REPO_URL = "https://deb.torproject.org/torproject.org"
TOR_KEY_FPR = "A3C4F0F979CAA22CDBA8F512EE8CBC9E886DDD89"
TOR_KEYRING = "/usr/share/keyrings/deb.torproject.org-keyring.gpg"
TOR_SOURCES = "/etc/apt/sources.list.d/onionlab-torproject.sources"

APT_ENV = {"DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "a"}
APT_LOCK = ["-o", "DPkg::Lock::Timeout=600"]

# Logical package -> name per family (None = not needed / not available).
NAMES = {
    "tor":       {"deb": "tor", "rpm": "tor", "pac": "tor", "suse": "tor", "apk": "tor"},
    "nftables":  {"deb": "nftables", "rpm": "nftables", "pac": "nftables", "suse": "nftables",
                  "apk": "nftables"},
    "openssl":   {"deb": "openssl", "rpm": "openssl", "pac": "openssl", "suse": "openssl",
                  "apk": "openssl"},
    "chrony":    {"deb": "chrony", "rpm": "chrony", "pac": "chrony", "suse": "chrony",
                  "apk": "chrony"},
    "semanage":  {"deb": "policycoreutils-python-utils", "rpm": "policycoreutils-python-utils",
                  "suse": "policycoreutils-python-utils", "pac": None, "apk": None},
    "unattended": {"deb": "unattended-upgrades"},
    "gpg":       {"deb": "gpg"},
    "lyrebird":  {"deb": "lyrebird", "pac": "lyrebird", "apk": "lyrebird", "suse": "lyrebird"},
    # obfs4-only client; Fedora/EPEL call the package "obfs4".
    "obfs4proxy": {"deb": "obfs4proxy", "rpm": "obfs4", "suse": "obfs4proxy"},
    "ca":        {"deb": "ca-certificates", "rpm": "ca-certificates", "pac": "ca-certificates",
                  "suse": "ca-certificates", "apk": "ca-certificates"},
}


class Packages:
    def __init__(self, distro: Distro, state: dict, bundle=None, proxy=None):
        """``bundle``: an offline.Bundle; packages then come only from it.
        ``proxy``: (socks_url, http_url) of a Tor client; every download then
        goes through Tor (see torclient.py)."""
        self.d = distro
        self.state = state
        self.bundle = bundle
        self.proxy = proxy
        self._apt_conf = None
        self.family = distro.family
        if self.family is None:
            raise Fatal("unsupported distribution: %s (supported families: Debian/Ubuntu, "
                        "Fedora/RHEL, Arch, openSUSE, Alpine)" % distro.pretty)
        self._refreshed = False

    # ------------------------------------------------------------ queries
    def installed(self, name: str) -> bool:
        cmd = {
            "deb": ["dpkg-query", "-W", "-f=${Status}", name],
            "rpm": ["rpm", "-q", "--quiet", name],
            "suse": ["rpm", "-q", "--quiet", name],
            "pac": ["pacman", "-Q", name],
            "apk": ["apk", "info", "-e", name],
        }[self.family]
        proc = run(cmd, check=False)
        if self.family == "deb":
            return proc.returncode == 0 and "install ok installed" in proc.stdout
        return proc.returncode == 0

    def name(self, logical: str) -> str | None:
        return NAMES.get(logical, {}).get(self.family)

    # ------------------------------------------------------------ command lines
    def _apt(self, *args) -> list:
        extra = self.bundle.apt_options() if self.bundle else []
        return ["apt-get"] + APT_LOCK + extra + list(args)

    def _dnf(self, *args) -> list:
        extra = self.bundle.dnf_options() if self.bundle else []
        if self.proxy:
            extra.append("--setopt=proxy=" + self.proxy[0])
        return ["dnf"] + extra + list(args)

    def _env(self, base: dict | None = None) -> dict:
        env = dict(base or {})
        if self.bundle is not None and self.family == "deb":
            env["APT_CONFIG"] = self.bundle.apt_config()
        if self.proxy:
            socks, http = self.proxy
            # libcurl-based tools (dnf, zypper, pacman) use the SOCKS URL;
            # apk only knows HTTP proxies (CONNECT through Tor's HTTP tunnel).
            env.update({"ALL_PROXY": socks, "all_proxy": socks, "http_proxy": socks,
                        "https_proxy": http, "HTTPS_PROXY": http, "no_proxy": "", "NO_PROXY": ""})
            if self.family == "deb":
                env["APT_CONFIG"] = self._apt_proxy_conf()
        return env

    def _apt_proxy_conf(self) -> str:
        """An apt config that routes every apt download (apt-get and
        unattended-upgrade alike) through Tor."""
        if self._apt_conf is None:
            fd, path = tempfile.mkstemp(prefix="onionlab-apt-", suffix=".conf")
            socks = self.proxy[0]
            with os.fdopen(fd, "w") as fh:
                if os.path.exists("/etc/apt/apt.conf"):
                    fh.write('#include "/etc/apt/apt.conf";\n')
                fh.write('Acquire::http::Proxy "%s";\nAcquire::https::Proxy "%s";\n'
                         'Acquire::Retries "5";\n' % (socks, socks))
            self._apt_conf = path
        return self._apt_conf

    def close(self) -> None:
        if self._apt_conf:
            try:
                os.unlink(self._apt_conf)
            except OSError:
                pass
            self._apt_conf = None

    def _missing_from_bundle(self, pkgs: list) -> None:
        missing = [p for p in pkgs if p not in self.bundle.names]
        if missing:
            raise Fatal("package(s) %s are not in the offline bundle and this server does not "
                        "download packages when a bundle is used; rebuild the bundle"
                        % ", ".join(missing))

    # ------------------------------------------------------------ actions
    def refresh(self) -> None:
        if self._refreshed:
            return
        if self.family == "deb":
            run(self._apt("update", "-q"), env=self._env(APT_ENV), timeout=900)
        elif self.family == "rpm":
            run(self._dnf("-q", "-y", "makecache"), env=self._env(), timeout=900)
        elif self.family == "suse":
            run(["zypper", "--non-interactive", "--quiet", "refresh"], env=self._env(), timeout=900)
        elif self.family == "apk":
            run(["apk", "update", "-q"], env=self._env(), timeout=900)
        # Arch: refreshing alone (pacman -Sy) followed by installing creates an
        # unsupported partial upgrade; install() uses -Syu instead.
        self._refreshed = True

    def install(self, logical_names) -> list:
        """Install missing packages; record and return the ones we added."""
        wanted = []
        for logical in logical_names:
            pkg = self.name(logical) if logical in NAMES else logical
            if pkg and pkg not in wanted and not self.installed(pkg):
                wanted.append(pkg)
        if not wanted:
            return []
        if self.bundle:
            self._missing_from_bundle(wanted)
        info("installing packages%s: %s" % (" from the offline bundle" if self.bundle else "",
                                            " ".join(wanted)))
        self.refresh()
        if self.family == "deb":
            run(self._apt("install", "-y", "-q", "--no-install-recommends", *wanted),
                env=self._env(APT_ENV), timeout=1800)
        elif self.family == "rpm":
            run(self._dnf("install", "-y", "-q", *wanted), env=self._env(), timeout=1800)
        elif self.family == "suse":
            run(["zypper", "--non-interactive", "install", "--no-recommends"] + wanted,
                env=self._env(), timeout=1800)
        elif self.family == "pac":
            # Arch only supports full upgrades; this is the documented way.
            run(["pacman", "-Syu", "--noconfirm", "--needed"] + wanted, env=self._env(),
                timeout=3600)
        elif self.family == "apk":
            run(["apk", "add", "--no-progress"] + wanted, env=self._env(), timeout=1800)
        recorded = self.state.setdefault("packages_added", [])
        for pkg in wanted:
            if pkg not in recorded:
                recorded.append(pkg)
        return wanted

    def try_install(self, logical_names) -> bool:
        """Install optional packages; False (with a warning) if unavailable."""
        try:
            self.install(logical_names)
            return True
        except Fatal as exc:
            warn("optional package(s) %s not available here: %s"
                 % (", ".join(logical_names), str(exc).splitlines()[0]))
            return False

    def upgrade(self, pkgs) -> None:
        """Upgrade only the named packages (if installed)."""
        pkgs = [p for p in pkgs if self.installed(p)]
        if not pkgs:
            return
        if self.bundle:
            pkgs = [p for p in pkgs if p in self.bundle.names]
            if not pkgs:
                return
        if self.family == "deb":
            run(self._apt("update", "-q"), env=self._env(APT_ENV), timeout=900)
            run(self._apt("install", "-y", "-q", "--only-upgrade", "--no-install-recommends",
                          *pkgs), env=self._env(APT_ENV), timeout=1800)
        elif self.family == "rpm":
            run(self._dnf("upgrade", "-y", "-q", "--refresh", *pkgs), env=self._env(),
                timeout=1800)
        elif self.family == "suse":
            run(["zypper", "--non-interactive", "--quiet", "refresh"], env=self._env(), timeout=900)
            run(["zypper", "--non-interactive", "update"] + pkgs, env=self._env(), timeout=1800)
        elif self.family == "apk":
            run(["apk", "update", "-q"], env=self._env(), timeout=900)
            run(["apk", "upgrade", "--no-progress"] + pkgs, env=self._env(), timeout=1800)
        elif self.family == "pac":
            raise Fatal("Arch supports only full system upgrades: run 'pacman -Syu'")

    def security_upgrade(self) -> None:
        """Host-wide security updates using each distro's native notion of them."""
        if self.family == "deb":
            if not which("unattended-upgrade"):
                raise Fatal("unattended-upgrades is not installed")
            run(self._apt("update", "-q"), env=self._env(APT_ENV), timeout=900)
            run(["unattended-upgrade"], env=self._env(APT_ENV), timeout=3600)
        elif self.family == "rpm":
            run(self._dnf("upgrade", "-y", "-q", "--refresh", "--security"), env=self._env(),
                timeout=3600)
        elif self.family == "suse":
            run(["zypper", "--non-interactive", "patch", "--category", "security"],
                env=self._env(), timeout=3600)
        elif self.family == "apk":
            # Alpine stable branches receive only security and bug fixes.
            run(["apk", "update", "-q"], env=self._env(), timeout=900)
            run(["apk", "upgrade", "--no-progress"], env=self._env(), timeout=3600)
        elif self.family == "pac":
            raise Fatal("Arch supports only full system upgrades: run 'pacman -Syu' regularly")

    def _removal_is_contained(self, pkgs: list) -> bool:
        """True if removing ``pkgs`` would remove nothing else (no dependents)."""
        if self.family == "deb":
            proc = run(["apt-get", "-s", "purge"] + pkgs, check=False, env=APT_ENV)
            if proc.returncode != 0:
                return False
            removed = {line.split()[1] for line in proc.stdout.splitlines()
                       if line.startswith(("Remv ", "Purg "))}
            return removed <= set(pkgs)
        if self.family in ("rpm", "suse"):
            return run(["rpm", "-e", "--test"] + pkgs, check=False).returncode == 0
        if self.family == "pac":
            return run(["pacman", "-R", "--print"] + pkgs, check=False).returncode == 0
        return True  # apk del only drops from 'world'; dependents keep the package

    def remove(self, pkgs) -> list:
        """Remove packages onionlab added — but never anything that other
        software now depends on (those are kept and reported)."""
        pkgs = [p for p in pkgs if self.installed(p)]
        if pkgs and not self._removal_is_contained(pkgs):
            pkgs = [p for p in pkgs if self._removal_is_contained([p])]
        if not pkgs:
            return []
        if self.family == "deb":
            run(["apt-get"] + APT_LOCK + ["purge", "-y", "-q"] + pkgs, env=APT_ENV)
        elif self.family in ("rpm", "suse"):
            run(["rpm", "-e"] + pkgs)  # verified dependency-safe above
        elif self.family == "pac":
            run(["pacman", "-R", "--noconfirm"] + pkgs)
        elif self.family == "apk":
            run(["apk", "del", "--no-progress"] + pkgs)
        return pkgs

    # ------------------------------------------------------------ EPEL
    def ensure_epel(self) -> None:
        """tor for RHEL-family systems lives in EPEL."""
        if self.bundle and self.d.is_el:
            if not self.installed("epel-release"):
                self.install(["epel-release"])
            return
        if not self.d.is_el or self.installed("epel-release") or self.installed("oracle-epel-release-el%d" % self.d.major_version):
            return
        if self.d.id == "ol":
            self.install(["oracle-epel-release-el%d" % self.d.major_version])
        elif self.d.id == "rhel":
            url = ("https://dl.fedoraproject.org/pub/epel/epel-release-latest-%d.noarch.rpm"
                   % self.d.major_version)
            run(["dnf", "install", "-y", "-q", url], timeout=900)
            self.state.setdefault("packages_added", []).append("epel-release")
        else:  # Rocky, Alma, CentOS Stream ship epel-release in their extras repo
            self.install(["epel-release"])
        self._refreshed = False

    # ------------------------------------------------------------ Tor Project repo
    def setup_tor_repo(self) -> bool:
        """Configure deb.torproject.org on Debian/Ubuntu. Returns True if used.

        Verifies the signing key's fingerprint (exactly one primary key, the
        expected one) before trusting it, checks the repository actually
        serves this release and architecture, and falls back to the distro
        package otherwise.
        """
        if self.bundle:
            return self._tor_repo_from_bundle()
        codename = self.d.codename
        arch = run(["dpkg", "--print-architecture"]).stdout.strip()
        if not codename:
            warn("no release codename in os-release; using the distribution's tor package")
            return False
        try:
            release = _fetch("%s/dists/%s/Release" % (TOR_REPO_URL, codename), 512 * 1024).decode()
        except OSError as exc:
            warn("Tor Project repository unreachable or has no '%s' release (%s); "
                 "using the distribution's tor package" % (codename, exc))
            return False
        archs = re.search(r"^Architectures:\s*(.+)$", release, re.M)
        if not archs or arch not in archs.group(1).split():
            warn("Tor Project repository has no %s build for '%s'; using the distribution's "
                 "tor package" % (arch, codename))
            return False
        self.install(["gpg", "ca"])
        key = _fetch("%s/%s.asc" % (TOR_REPO_URL, TOR_KEY_FPR), 256 * 1024)
        with tempfile.TemporaryDirectory() as home:
            os.chmod(home, 0o700)
            listing = run(["gpg", "--homedir", home, "--batch", "--with-colons",
                           "--show-keys", "--with-fingerprint", "-"], input_text=key.decode()).stdout
            primaries, fprs, expect_fpr = 0, [], False
            for line in listing.splitlines():
                fields = line.split(":")
                if fields[0] == "pub":
                    primaries += 1
                    expect_fpr = True
                elif fields[0] == "fpr" and expect_fpr:
                    fprs.append(fields[9])
                    expect_fpr = False
                elif fields[0] == "sub":
                    expect_fpr = False
            if primaries != 1 or fprs != [TOR_KEY_FPR]:
                raise Fatal("Tor Project signing key failed fingerprint verification "
                            "(got %s); refusing to add the repository" % (fprs or "no key"))
            dearmored = subprocess.run(["gpg", "--homedir", home, "--batch", "--dearmor"],
                                       input=key, capture_output=True, check=True).stdout
        write_file(TOR_KEYRING, dearmored, 0o644)
        write_file(TOR_SOURCES, "\n".join([
            "# Added by onionlab (removed by 'onionlab uninstall')",
            "Types: deb",
            "URIs: %s" % TOR_REPO_URL,
            "Suites: %s" % codename,
            "Components: main",
            "Architectures: %s" % arch,
            "Signed-By: %s" % TOR_KEYRING,
            ""]), 0o644)
        self.state["tor_repo"] = True
        self._refreshed = False
        try:
            # The keyring package keeps the signing key current from now on.
            self.install(["deb.torproject.org-keyring"])
        except Fatal:
            # Never leave a half-configured repository behind.
            self.remove_tor_repo()
            self.state.pop("tor_repo", None)
            raise
        ok("Tor Project repository configured (signing key %s verified)" % TOR_KEY_FPR[-16:])
        return True

    def _tor_repo_from_bundle(self) -> bool:
        """Configure deb.torproject.org from the key and sources the bundle
        builder verified (fingerprint checked there); nothing is fetched.
        Later updates reach the repository only through Tor."""
        keyring = self.bundle.meta("tor-keyring.gpg")
        codename = self.d.codename
        if not os.path.isfile(keyring) or not codename:
            return False
        with open(keyring, "rb") as fh:
            key = fh.read()
        if which("gpg"):
            with tempfile.TemporaryDirectory() as home:
                os.chmod(home, 0o700)
                listing = subprocess.run(
                    ["gpg", "--homedir", home, "--batch", "--with-colons", "--show-keys",
                     "--with-fingerprint", "-"], input=key, capture_output=True).stdout.decode()
            fprs = [l.split(":")[9] for l in listing.splitlines() if l.startswith("fpr:")]
            if not fprs or fprs[0] != TOR_KEY_FPR:
                raise Fatal("the bundle's Tor Project key has the wrong fingerprint; refusing it")
        arch = run(["dpkg", "--print-architecture"]).stdout.strip()
        write_file(TOR_KEYRING, key, 0o644)
        # Written here, never copied from the bundle.
        write_file(TOR_SOURCES, "\n".join([
            "# Added by onionlab (removed by 'onionlab uninstall')",
            "Types: deb", "URIs: %s" % TOR_REPO_URL, "Suites: %s" % codename,
            "Components: main", "Architectures: %s" % arch, "Signed-By: %s" % TOR_KEYRING,
            ""]), 0o644)
        self.state["tor_repo"] = True
        self._refreshed = False
        if "deb.torproject.org-keyring" in self.bundle.names:
            self.install(["deb.torproject.org-keyring"])
        ok("Tor Project repository configured from the bundle (key %s)" % TOR_KEY_FPR[-16:])
        return True

    def remove_tor_repo(self) -> None:
        if os.path.exists(TOR_SOURCES):
            os.unlink(TOR_SOURCES)
        # The keyring file is ours unless the keyring package took it over.
        if os.path.exists(TOR_KEYRING) and not self.installed("deb.torproject.org-keyring"):
            os.unlink(TOR_KEYRING)


def _fetch(url: str, limit: int) -> bytes:
    # Look like apt itself fetching from the repository (what any Tor-repo
    # user's machine sends), never like onionlab.
    version = run(["apt-get", "--version"], check=False).stdout.split()
    apt = version[1] if len(version) > 1 else "2.6.1"
    req = urllib.request.Request(url, headers={"User-Agent": "Debian APT-HTTP/1.3 (%s)" % apt})
    with _NO_PROXY_OPENER.open(req, timeout=30) as resp:  # TLS verified by default
        data = resp.read(limit + 1)
    if len(data) > limit:
        raise OSError("response too large")
    return data
