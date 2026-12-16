#!/usr/bin/env python3
"""onionlab customization wizard — run on YOUR computer, before deploying.

    python3 wizard.py            interactive setup: writes config/onionlab.ini
                                 and scaffolds your own modules in site/
    python3 wizard.py check      validate config/onionlab.ini and site/ modules
    python3 wizard.py preview    run the site locally (http://127.0.0.1:8080)

Then copy this directory to the server and run:  sudo ./install.sh

Standard library only; works anywhere Python >= 3.9 runs (Linux, macOS,
Windows). Nothing here touches the network.
"""

from __future__ import annotations

import argparse
import os
import shutil
import re
import sys
import tempfile

REPO = os.path.dirname(os.path.abspath(__file__))
CONFIG = os.path.join(REPO, "config", "onionlab.ini")
SITE = os.path.join(REPO, "site")
sys.path.insert(0, os.path.join(REPO, "app"))

SCAFFOLDS = {
    "my_captcha.py": '''"""Your captcha provider. Wired in by: [captcha] provider = my_captcha:MyCaptcha

This starter asks a small arithmetic question. It shows the interface;
replace the puzzle with your own (e.g. a stronger image captcha, a
proof-of-work puzzle, or a question only your community can answer).
Keep it JavaScript-free if Tor Browser "Safest" users should get through.
"""

import hmac
import secrets
import threading
import time

from onionlab_app.web import Markup, escape


class MyCaptcha:
    def __init__(self, options: dict, state_dir: str):
        self.ttl = int(options.get("ttl_seconds", 600))
        self._pending = {}           # challenge id -> (answer, expires)
        self._lock = threading.Lock()

    def challenge(self) -> Markup:
        a, b = secrets.randbelow(9) + 1, secrets.randbelow(9) + 1
        cid = secrets.token_urlsafe(16)
        with self._lock:
            now = time.monotonic()
            self._pending = {k: v for k, v in self._pending.items() if v[1] > now}
            self._pending[cid] = (str(a + b), now + self.ttl)
        return Markup(
            '<input type="hidden" name="captcha_id" value="%s">'
            '<label for="captcha_answer">What is %d + %d?</label>'
            '<input id="captcha_answer" name="captcha_answer" required autocomplete="off">'
            % (escape(cid), a, b))

    def verify(self, form: dict) -> bool:
        with self._lock:
            entry = self._pending.pop(form.get("captcha_id", ""), None)  # single use
        if entry is None or time.monotonic() > entry[1]:
            return False
        return hmac.compare_digest(form.get("captcha_answer", "").strip().encode(),
                                   entry[0].encode())

    def routes(self) -> dict:
        return {}
''',
    "my_auth.py": '''"""Your account backend. Wired in by: [auth] backend = my_auth:MyAuth

This starter extends the built-in SQLite backend so you can change policy
(username rules, password rules, session lifetime) without re-implementing
storage. To use another database, implement the same six members from
scratch — see site/README.md.
"""

from onionlab_app.auth.sqlite import SQLiteAuth


class MyAuth(SQLiteAuth):
    def register(self, username: str, password: str):
        # Example policy hook: require a longer password than the default.
        if len(password) < 14:
            return "Password: at least 14 characters."
        return super().register(username, password)
''',
    "my_site.py": '''"""Your website. Wired in by: [app] site = my_site:create_app

create_app(ctx) must return a WSGI application. ctx provides: captcha,
auth, templates, csrf, state_dir, config, title (see app/onionlab_app/config.py).
This starter reuses the demo site and adds one page; you can instead return
a Flask/Django WSGI app (install those as distribution packages on the server).
"""

from onionlab_app import site as demo
from onionlab_app.web import Markup, Response


def create_app(ctx):
    wsgi = demo.create_app(ctx)

    def about(req):
        body = Markup("<h1>About</h1><p>Replace this page with your own content.</p>")
        return Response(ctx.templates.render("base.html", title="About", site_title=ctx.title,
                                             nav=Markup(""), content=body))

    wsgi.router.add("/about", about)
    return wsgi
''',
}


# ---------------------------------------------------------------- ini editing

def set_value(text: str, section: str, key: str, value: str) -> str:
    """Set ``key = value`` inside ``[section]``, keeping comments and layout."""
    lines = text.splitlines()
    current, section_end = None, None
    for i, line in enumerate(lines):
        header = re.match(r"^\s*\[([^\]]+)\]", line)
        if header:
            if current == section:
                section_end = i
            current = header.group(1).strip()
            continue
        if current == section and re.match(r"^\s*%s\s*=" % re.escape(key), line):
            lines[i] = "%s = %s" % (key, value)
            return "\n".join(lines) + "\n"
    if current == section and section_end is None:
        section_end = len(lines)
    if section_end is None:
        lines += ["", "[%s]" % section]
        section_end = len(lines)
    while section_end > 0 and not lines[section_end - 1].strip():
        section_end -= 1
    lines.insert(section_end, "%s = %s" % (key, value))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- prompting

def ask(question: str, default: str = "") -> str:
    suffix = " [%s]" % default if default else ""
    reply = input("%s%s: " % (question, suffix)).strip()
    return reply or default


def choose(question: str, options: list, default: int = 1) -> int:
    print(question)
    for i, (label, desc) in enumerate(options, 1):
        print("  %d) %-8s %s" % (i, label, desc))
    while True:
        reply = ask("Choose", str(default))
        if reply.isdigit() and 1 <= int(reply) <= len(options):
            return int(reply)
        print("  Please enter a number from 1 to %d." % len(options))


def yes(question: str, default: bool = True) -> bool:
    reply = ask(question + " (y/n)", "y" if default else "n").lower()
    return reply.startswith("y")


def scaffold(name: str) -> None:
    path = os.path.join(SITE, name)
    if os.path.exists(path):
        print("  kept existing site/%s" % name)
        return
    os.makedirs(SITE, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(SCAFFOLDS[name])
    print("  created site/%s — edit it to make it yours" % name)


def interactive() -> int:
    with open(CONFIG, encoding="utf-8") as fh:
        text = fh.read()
    print("onionlab wizard — configures your copy before deployment.\n"
          "Press Enter to accept a [default].\n")

    site = choose("What should the onion service serve?", [
        ("demo", "hello world + captcha-protected registration and sign-in"),
        ("static", "your own static website (files in site/static/)"),
        ("custom", "your own Python/WSGI app (scaffolds site/my_site.py)"),
    ])
    text = set_value(text, "app", "title", ask("Site title", "Welcome"))
    if site == 1:
        text = set_value(text, "app", "site", "demo")
    elif site == 2:
        text = set_value(text, "app", "site", "static")
        print("  Put your website in site/static/ (index.html is the start page).")
    else:
        text = set_value(text, "app", "site", "my_site:create_app")
        scaffold("my_site.py")

    if site != 2:
        captcha = choose("\nCaptcha on registration and sign-in?", [
            ("circle", "click the open circle (no JavaScript)"),
            ("simple", "type the characters in an image (no JavaScript)"),
            ("custom", "your own (scaffolds site/my_captcha.py)"),
            ("none", "no captcha (not recommended: invites automated abuse)"),
        ])
        text = set_value(text, "captcha", "provider",
                         {1: "circle", 2: "simple", 3: "my_captcha:MyCaptcha",
                          4: "none"}[captcha])
        if captcha == 3:
            scaffold("my_captcha.py")
        auth = choose("\nUser accounts?", [
            ("sqlite", "built-in: SQLite database, scrypt passwords, no e-mail"),
            ("custom", "your own backend/database (scaffolds site/my_auth.py)"),
            ("none", "no accounts (public pages only)"),
        ])
        text = set_value(text, "auth", "backend", {1: "sqlite", 2: "my_auth:MyAuth", 3: "none"}[auth])
        if auth == 2:
            scaffold("my_auth.py")

    print("\nServer hardening (applied by install.sh on the server):")
    text = set_value(text, "host", "firewall", "yes" if yes("  Inbound default-deny firewall?") else "no")
    ports = ask("  Extra inbound ports to keep open besides SSH (e.g. '443 51820/udp', blank = none)", "")
    text = set_value(text, "host", "allow_ports", ports)
    print("  SSH: always key-only. Put your public key on the server first (ssh-copy-id).")
    text = set_value(text, "host", "auto_updates",
                     "yes" if yes("  Daily automatic tor + security updates?") else "no")
    bridges = choose("\nHide that the server uses Tor from its hosting network (bridges)?", [
        ("none", "connect to Tor directly (simplest, most robust)"),
        ("auto", "fetch obfs4/webtunnel bridges automatically at install"),
        ("manual", "paste bridge lines you obtained yourself (most discreet)"),
    ])
    text = set_value(text, "tor", "bridges", {1: "none", 2: "auto", 3: "manual"}[bridges])
    if bridges == 3:
        print("  Paste bridge lines (obfs4/webtunnel), empty line to finish:")
        lines = []
        while True:
            line = input("  > ").strip()
            if not line:
                break
            lines.append(line)
        text = set_value(text, "tor", "bridge_lines", "\n    ".join([""] + lines))

    # Atomic, with the previous file kept as onionlab.ini.bak.
    if os.path.exists(CONFIG):
        shutil.copy2(CONFIG, CONFIG + ".bak")
    tmp = CONFIG + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, CONFIG)
    print("\nWrote config/onionlab.ini (previous version: onionlab.ini.bak).")
    status = check()
    if status != 0:
        return status
    print("\nOffline package bundle (recommended): your server then downloads nothing,\n"
          "so its hosting provider never sees it fetch tor. Needs podman or docker here.")
    if yes("Build a bundle now?", True):
        target = ask("Server distribution and version (e.g. debian:13, ubuntu:24.04, "
                     "fedora:43, rocky:9)", "debian:13")
        arch = "arm64" if choose("Server CPU", [("x86-64", "most VPS"), ("arm64", "ARM servers")], 1) == 2 \
            else "amd64"
        import bundle
        try:
            bundle.main(["--target", target, "--arch", arch])
        except SystemExit as exc:
            if exc.code:
                print("Bundle not built; you can retry with: python3 wizard.py bundle --target "
                      + target)
    print("\nNext:\n  python3 wizard.py preview      # look at it locally\n"
          "  copy this whole directory to the server (scp -r / rsync over SSH), then:\n"
          "  sudo ./install.sh")
    return 0


# ---------------------------------------------------------------- check / preview

def check() -> int:
    from onionlab_app.config import ConfigError, build
    # The server-side settings ([tor], [host]) are validated by the same code
    # the installer runs, so a typo fails here rather than on the server.
    sys.path.insert(0, os.path.join(REPO, "admin"))
    from onionlab_admin.common import Fatal
    from onionlab_admin.settings import Settings
    try:
        Settings.load(CONFIG)
    except Fatal as exc:
        print("check FAILED: %s" % exc)
        return 1
    with tempfile.TemporaryDirectory() as state:
        try:
            _app, cfg = build(CONFIG, SITE, state)
        except (ConfigError, OSError, ValueError) as exc:
            print("check FAILED: %s" % exc)
            return 1
    print("check OK: site=%s, captcha=%s, auth=%s" % (
        cfg.get("site"), cfg.parser.get("captcha", "provider"), cfg.parser.get("auth", "backend")))
    return 0


def preview(port: int) -> int:
    from onionlab_app.config import ConfigError, build
    from onionlab_app.server import Limits, run
    with tempfile.TemporaryDirectory(prefix="preview-") as state:   # removed afterwards
        try:
            wsgi, _cfg = build(CONFIG, SITE, state)
        except (ConfigError, OSError, ValueError) as exc:
            print("cannot start preview: %s" % exc)
            return 1
        print("Preview: http://127.0.0.1:%d/   (Ctrl+C to stop; test accounts are discarded)"
              % port)
        try:
            run(wsgi, "127.0.0.1", port, Limits(), proxy_protocol=False)
        except KeyboardInterrupt:
            pass
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    if len(sys.argv) > 1 and sys.argv[1] == "bundle":
        import bundle
        return bundle.main(sys.argv[2:])
    if len(sys.argv) > 1 and sys.argv[1] == "vanity":
        import vanity
        return vanity.main(sys.argv[2:])
    parser.add_argument("command", nargs="?", default="setup",
                        choices=("setup", "check", "preview", "bundle", "vanity"))
    parser.add_argument("--port", type=int, default=8080, help="preview port (default 8080)")
    args = parser.parse_args()
    if sys.version_info < (3, 9):
        print("Python 3.9 or newer is required.")
        return 1
    if args.command == "check":
        return check()
    if args.command == "preview":
        return preview(args.port)
    try:
        return interactive()
    except (KeyboardInterrupt, EOFError):
        print("\naborted; nothing written")
        return 1


if __name__ == "__main__":
    sys.exit(main())
