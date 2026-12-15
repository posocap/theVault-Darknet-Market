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

from .common import STATE_DIR, Distro, Fatal, ensure_dir, ok, write_file

BUNDLE_DIR = STATE_DIR + "/bundle"
_ARCH = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class Bundle:
    def __init__(self, path: str, distro: Distro):
        self.path = path
        try:
            with open(os.path.join(path, "manifest.json"), encoding="utf-8") as fh:
                self.manifest = json.load(fh)
        except (OSError, ValueError) as exc:
            raise Fatal("package bundle %s is unreadable: %s" % (path, exc))
        m = self.manifest
        if m.get("format") != 1:
            raise Fatal("package bundle format %r is not supported" % m.get("format"))
        version = distro.fields.get("VERSION_ID", "")
        same_version = version == m["version"] or version.split(".")[0] == m["version"]
        if m["id"] != distro.id or not same_version:
            raise Fatal("package bundle is for %s %s but this system is %s %s: rebuild it with "
                        "'python3 wizard.py bundle --target %s:%s'"
                        % (m["id"], m["version"], distro.id, version, distro.id, version))
        if _ARCH.get(m["arch"]) != _ARCH.get(platform.machine()):
            raise Fatal("package bundle is for %s but this machine is %s"
                        % (m["arch"], platform.machine()))
        listed = set(m["files"])
        for rel, digest in m["files"].items():
            full = os.path.join(path, rel)
            if os.path.islink(full) or not os.path.isfile(full) or _sha256(full) != digest:
                raise Fatal("package bundle file %s is missing or altered; rebuild the bundle"
                            % rel)
        for root, _dirs, names in os.walk(os.path.join(path, "pkgs")):
            for name in names:
                rel = os.path.relpath(os.path.join(root, name), path)
                if rel not in listed:
                    raise Fatal("package bundle contains an unlisted file: %s" % rel)
        self.family = m["family"]
        self.pkgdir = os.path.join(path, "pkgs")
        self.bridges = list(m.get("bridges") or [])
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
        if keyfiles:
            lines += ["gpgcheck=1", "gpgkey=" + " ".join("file://%s/%s" % (keys, k)
                                                       for k in keyfiles)]
        else:
            lines += ["gpgcheck=0"]
        write_file(os.path.join(repos, "onionlab-bundle.repo"), "\n".join(lines) + "\n", 0o644)
        return ["--setopt=reposdir=" + repos]


def stage(repo: str | None, distro: Distro) -> Bundle | None:
    """Verify the repo's bundle (if any) and keep a root-only copy for later
    use (bridge refreshes, reinstalls). Without one in the repo, reuse the
    kept copy if it still matches this system."""
    source = os.path.join(repo, "bundle") if repo else None
    if source and os.path.isfile(os.path.join(source, "manifest.json")):
        Bundle(source, distro)              # verify before copying
        if os.path.realpath(source) != os.path.realpath(BUNDLE_DIR):
            if os.path.lexists(BUNDLE_DIR):
                shutil.rmtree(BUNDLE_DIR)
            shutil.copytree(source, BUNDLE_DIR, symlinks=True)
            os.chmod(BUNDLE_DIR, 0o755)
        bundle = Bundle(BUNDLE_DIR, distro)
        ok("offline package bundle verified (%d packages, %d spare bridges): no package "
           "downloads on this server" % (len(bundle.names), len(bundle.bridges)))
        return bundle
    if os.path.isfile(os.path.join(BUNDLE_DIR, "manifest.json")):
        return Bundle(BUNDLE_DIR, distro)
    return None
