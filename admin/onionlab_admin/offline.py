"""Offline package bundles (built on the operator's computer by bundle.py).

With a bundle, installing makes no network request for packages at all: the
hosting provider never sees the server fetch tor, its transports or anything
from torproject.org. Every file is checked against the bundle's manifest
before use, and the bundle must match this system (distribution, version,
architecture) exactly. A package missing from the bundle is an error, never
a silent download.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil

import tempfile
import time

from .common import STATE_DIR, Distro, Fatal, ensure_dir, ok, run, warn, which, write_file

BUNDLE_DIR = STATE_DIR + "/bundle"
_ARCH = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# Files at the top of a bundle besides those the manifest lists.
TOP_FILES = {"manifest.json", "manifest.json.sig", "SHA256SUMS", "SHA256SUMS.sig"}
SIGN_NAMESPACE = "package-bundle"


def verify_signature(path: str, signature: str, public_keys: list) -> None:
    """The file must carry an SSH signature (ssh-keygen -Y sign) by one of
    ``public_keys`` (the administrators' authorized keys): the bundle is then
    known to come from someone who can log in here, and nothing in it is used
    before this check passes."""
    if not public_keys:
        raise Fatal("no administrator SSH public key to check the bundle signature against")
    keygen = which("ssh-keygen")
    if not keygen:
        raise Fatal("ssh-keygen is needed to verify the bundle signature")
    if not os.path.isfile(signature) or os.path.islink(signature):
        raise Fatal("the package bundle is not signed; sign it on your computer: "
                    "python3 wizard.py bundle --sign-key ~/.ssh/YOUR_KEY ...")
    with tempfile.TemporaryDirectory() as tmp:
        allowed = os.path.join(tmp, "allowed_signers")
        with open(allowed, "w", encoding="utf-8") as fh:
            for key in public_keys:
                fh.write('admin namespaces="%s" %s\n' % (SIGN_NAMESPACE, key))
        with open(path, encoding="utf-8") as src:
            content = src.read()
        proc = run([keygen, "-Y", "verify", "-f", allowed, "-I", "admin",
                    "-n", SIGN_NAMESPACE, "-s", signature], check=False, input_text=content)
    if proc.returncode != 0:
        raise Fatal("the package bundle's signature does not match any administrator's SSH "
                    "key: refusing to use it (%s)" % (proc.stderr or proc.stdout).strip()[-200:])


def _safe_rel(rel) -> bool:
    return (isinstance(rel, str) and rel and not rel.startswith("/")
            and os.path.normpath(rel) == rel and not rel.startswith(".."))


class Bundle:
    def __init__(self, path: str, distro: Distro, public_keys: list):
        self.path = path
        manifest_path = os.path.join(path, "manifest.json")
        if os.path.islink(path) or os.path.islink(manifest_path):
            raise Fatal("package bundle %s: symlinks are not allowed" % path)
        verify_signature(manifest_path, manifest_path + ".sig", public_keys)
        try:
            with open(manifest_path, encoding="utf-8") as fh:
                m = json.load(fh)
            assert m["format"] == 1
            for key in ("id", "version", "family", "arch"):
                assert isinstance(m[key], str) and m[key]
            assert m["family"] in ("deb", "rpm")
            assert isinstance(m["files"], dict) and m["files"]
            assert all(_safe_rel(r) and isinstance(d, str) and len(d) == 64
                       for r, d in m["files"].items())
            assert isinstance(m.get("bridges", []), list)
            assert isinstance(m["created"], int) and m["created"] > 0
        except (OSError, ValueError, KeyError, TypeError, AssertionError):
            raise Fatal("package bundle manifest is malformed or of an unsupported format; "
                        "rebuild the bundle")
        self.manifest = m
        version = distro.fields.get("VERSION_ID", "")
        same_version = version == m["version"] or (
            # RHEL-family minor releases share one repository per major.
            getattr(distro, "is_el", False) and version.split(".")[0] == m["version"])
        if m["id"] != distro.id or not same_version:
            raise Fatal("package bundle is for %s %s but this system is %s %s: rebuild it with "
                        "'python3 wizard.py bundle --target %s:%s'"
                        % (m["id"], m["version"], distro.id, version, distro.id, version))
        mine = _ARCH.get(platform.machine())
        if mine is None or _ARCH.get(m["arch"]) != mine:
            raise Fatal("package bundle is for %s but this machine is %s"
                        % (m["arch"], platform.machine()))
        for rel, digest in m["files"].items():
            full = os.path.join(path, rel)
            if os.path.islink(full) or not os.path.isfile(full) or _sha256(full) != digest:
                raise Fatal("package bundle file %s is missing or altered; rebuild the bundle"
                            % rel)
        # Nothing may be present that the signed manifest does not list.
        for root, dirs, names in os.walk(path):
            for name in dirs + names:
                full = os.path.join(root, name)
                rel = os.path.relpath(full, path)
                if os.path.islink(full):
                    raise Fatal("package bundle contains a symlink: %s" % rel)
                if name in names and rel not in m["files"] and rel not in TOP_FILES:
                    raise Fatal("package bundle contains an unlisted file: %s" % rel)
        self.created = m["created"]
        if self.created > time.time() + 86400:
            raise Fatal("the package bundle claims to be from the future; rebuild it (and check "
                        "the clock of the computer that built it)")
        self.age_days = (time.time() - self.created) / 86400
        self.family = m["family"]
        self.pkgdir = os.path.join(path, "pkgs")
        self.bridges = [b for b in m.get("bridges", []) if isinstance(b, str)]
        self.names = self._names()

    def _names(self) -> set:
        """Package names the bundle can install."""
        names = set()
        if self.family == "deb":
            with open(os.path.join(self.pkgdir, "Packages"), encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("Package: "):
                        names.add(line[9:].strip())
        else:
            for name in os.listdir(self.pkgdir):
                if name.endswith(".rpm"):
                    # name-version-release.arch.rpm
                    names.add(name.rsplit("-", 2)[0])
        return names

    def meta(self, name: str) -> str:
        return os.path.join(self.path, "meta", name)

    # --------------------------------------------------- package-tool options
    def apt_options(self) -> list:
        """apt-get options that see only the bundle (system sources hidden)."""
        base = os.path.join(STATE_DIR, "bundle-apt")
        parts, lists = os.path.join(base, "sources.list.d"), os.path.join(base, "lists")
        ensure_dir(parts, 0o755)
        ensure_dir(os.path.join(lists, "partial"), 0o755)
        write_file(os.path.join(parts, "onionlab-bundle.list"),
                   # trusted=yes: every file was verified against the manifest
                   # above; apt itself checked each package's signed hash when
                   # the bundle was built.
                   "deb [trusted=yes] file:%s ./\n" % self.pkgdir, 0o644)
        return ["-o", "Dir::Etc::SourceList=/dev/null", "-o", "Dir::Etc::SourceParts=" + parts,
                "-o", "Dir::State::Lists=" + lists, "-o", "APT::Get::List-Cleanup=0",
                "-o", "APT::Sandbox::User=root"]

    def dnf_options(self) -> list:
        """dnf options that see only the bundle, with signature checking on
        against the distribution keys shipped in the bundle."""
        repos = os.path.join(STATE_DIR, "bundle-repos")
        ensure_dir(repos, 0o755)
        keys = os.path.join(self.path, "meta", "keys")
        keyfiles = sorted(os.listdir(keys)) if os.path.isdir(keys) else []
        lines = ["[onionlab-bundle]", "name=onionlab offline bundle",
                 "baseurl=file://%s" % self.pkgdir, "enabled=1", "metadata_expire=never"]
        if not keyfiles:
            raise Fatal("the package bundle carries no distribution signing keys; rebuild it")
        # Every package must carry a valid distribution signature (keys are
        # covered by the bundle's signed manifest).
        lines += ["gpgcheck=1", "gpgkey=" + " ".join("file://%s/%s" % (keys, k)
                                                   for k in keyfiles)]
        write_file(os.path.join(repos, "onionlab-bundle.repo"), "\n".join(lines) + "\n", 0o644)
        return ["--setopt=reposdir=" + repos, "--noplugins"]

    def apt_config(self) -> str:
        """An APT_CONFIG file for bundle installs. apt reads it BEFORE
        apt.conf.d, so pointing Dir::Etc::Parts at an empty directory keeps
        the system's own apt settings and hooks (proxies, Post-Invoke
        commands that may fetch) out of an offline install."""
        base = os.path.join(STATE_DIR, "bundle-apt")
        empty = os.path.join(base, "no-parts")
        ensure_dir(empty, 0o755)
        path = os.path.join(base, "apt.conf")
        write_file(path, 'Dir::Etc::Parts "%s";\nDir::Etc::Main "/dev/null";\n' % empty, 0o644)
        return path


def stage(repo: str | None, distro: Distro) -> Bundle | None:
    """Verify the repo's bundle (if any) and keep a root-only copy for later
    use (bridge refreshes, reinstalls). Without one in the repo, reuse the
    kept copy if it still matches this system."""
    from .host import admin_public_keys
    keys = admin_public_keys()
    source = os.path.join(repo, "bundle") if repo else None
    if source and os.path.lexists(os.path.join(source, "manifest.json")):
        Bundle(source, distro, keys)        # verify before copying
        if os.path.realpath(source) != os.path.realpath(BUNDLE_DIR):
            if os.path.lexists(BUNDLE_DIR):
                shutil.rmtree(BUNDLE_DIR)
            shutil.copytree(source, BUNDLE_DIR, symlinks=True)
        # Root-only: it holds the spare bridges.
        os.chmod(BUNDLE_DIR, 0o700)
        bundle = Bundle(BUNDLE_DIR, distro, keys)
        ok("offline package bundle verified (%d packages, %d spare bridges): no package "
           "downloads on this server" % (len(bundle.names), len(bundle.bridges)))
        return bundle
    if os.path.isfile(os.path.join(BUNDLE_DIR, "manifest.json")):
        try:
            return Bundle(BUNDLE_DIR, distro, keys)
        except Fatal as exc:
            warn("the kept package bundle is no longer usable (%s); ignoring it" % exc)
    return None
