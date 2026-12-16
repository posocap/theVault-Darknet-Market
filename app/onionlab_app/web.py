"""Minimal WSGI toolkit: Request, Response, Router, templates, CSRF, static files.

Deliberately small and dependency-free. It exists so the demo site works
with nothing but the Python standard library. A customized site is free to
use Flask, Django, etc. instead — anything that is a WSGI callable.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import mimetypes
import os
import stat
import secrets
import string
import urllib.parse
from http import HTTPStatus

# Strict by default: no scripts, no third-party anything. Styles and images
# only from this origin. Tor Browser's "Safest" mode works with every page.
DEFAULT_SECURITY_HEADERS = (
    ("Content-Security-Policy",
     "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; "
     "frame-ancestors 'none'; base-uri 'none'"),
    ("Referrer-Policy", "no-referrer"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("Permissions-Policy", "interest-cohort=(), camera=(), microphone=(), geolocation=()"),
)

MAX_FORM_FIELDS = 32


class Markup(str):
    """A string that is already safe HTML (not escaped again by templates)."""


def escape(value) -> Markup:
    if isinstance(value, Markup):
        return value
    return Markup(html.escape(str(value), quote=True))


# --------------------------------------------------------------------- request

class Request:
    def __init__(self, environ: dict):
        self.environ = environ
        self.method = environ.get("REQUEST_METHOD", "GET")
        self.path = environ.get("PATH_INFO", "/") or "/"
        self.query = _parse_pairs(environ.get("QUERY_STRING", ""))
        self.circuit_id = environ.get("onionlab.circuit_id")
        self.cookies = parse_cookies(environ.get("HTTP_COOKIE", ""))
        self._form = None

    @property
    def form(self) -> dict:
        if self._form is None:
            self._form = {}
            ctype = self.environ.get("CONTENT_TYPE", "").split(";")[0].strip().lower()
            if self.method == "POST" and ctype == "application/x-www-form-urlencoded":
                length = int(self.environ.get("CONTENT_LENGTH") or 0)
                raw = self.environ["wsgi.input"].read(length)
                try:
                    self._form = _parse_pairs(raw.decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    self._form = {}
        return self._form


def _parse_pairs(text: str) -> dict:
    """Parse a query/form string into {name: first value}; bounded field count."""
    if not text:
        return {}
    try:
        pairs = urllib.parse.parse_qsl(text, keep_blank_values=True,
                                       max_num_fields=MAX_FORM_FIELDS)
    except ValueError:
        return {}
    result: dict = {}
    for key, value in pairs:
        result.setdefault(key, value)
    return result


def parse_cookies(header: str) -> dict:
    cookies: dict = {}
    for part in header.split(";")[:50]:
        name, sep, value = part.strip().partition("=")
        if sep and name and name not in cookies:
            cookies[name] = value.strip('"')
    return cookies


# -------------------------------------------------------------------- response

class Response:
    def __init__(self, body=b"", status: int = 200,
                 content_type: str = "text/html; charset=utf-8", headers=None):
        self.body = body.encode("utf-8") if isinstance(body, str) else body
        self.status = status
        self.headers = [("Content-Type", content_type), ("Cache-Control", "no-store")]
        if headers:
            self.headers.extend(headers)

    def set_header(self, name: str, value: str) -> "Response":
        self.headers = [(k, v) for k, v in self.headers if k.lower() != name.lower()]
        self.headers.append((name, value))
        return self

    def set_cookie(self, name: str, value: str, max_age: int | None = None) -> "Response":
        # No "Secure": the onion service speaks plain HTTP (the transport is
        # already end-to-end encrypted by tor), and Secure would stop the
        # cookie from working in clients that do not treat .onion as secure.
        attrs = ["%s=%s" % (name, value), "Path=/", "HttpOnly", "SameSite=Strict"]
        if max_age is not None:
            attrs.append("Max-Age=%d" % max_age)
        self.headers.append(("Set-Cookie", "; ".join(attrs)))
        return self

    def delete_cookie(self, name: str) -> "Response":
        return self.set_cookie(name, "", max_age=0)


def redirect(location: str) -> Response:
    return Response(b"", 303, "text/plain; charset=utf-8", [("Location", location)])


def text_response(text: str, status: int) -> Response:
    return Response(text, status, "text/plain; charset=utf-8")


# ---------------------------------------------------------------------- router

class Router:
    """Exact-path routes plus prefix routes; HEAD is served by GET handlers."""

    def __init__(self):
        self._exact: dict = {}
        self._prefix: list = []
        self.not_found = lambda req: text_response("404 Not Found\n", 404)

    def add(self, path: str, handler, methods=("GET",)) -> None:
        for method in methods:
            self._exact[(method, path)] = handler

    def add_prefix(self, prefix: str, handler, methods=("GET",)) -> None:
        self._prefix.append((prefix, frozenset(methods), handler))

    def dispatch(self, req: Request) -> Response:
        method = "GET" if req.method == "HEAD" else req.method
        handler = self._exact.get((method, req.path))
        if handler is not None:
            return handler(req)
        if any(p == req.path for (_m, p) in self._exact):
            return text_response("405 Method Not Allowed\n", 405)
        for prefix, methods, handler in self._prefix:
            if req.path.startswith(prefix):
                if method not in methods:
                    return text_response("405 Method Not Allowed\n", 405)
                return handler(req)
        return self.not_found(req)


class WsgiApp:
    """Wrap a Router as a WSGI callable and apply the security headers."""

    def __init__(self, router: Router, security_headers=DEFAULT_SECURITY_HEADERS):
        self.router = router
        self.security_headers = tuple(security_headers)

    def __call__(self, environ, start_response):
        resp = self.router.dispatch(Request(environ))
        names = {k.lower() for k, _ in resp.headers}
        headers = list(resp.headers) + [(k, v) for k, v in self.security_headers
                                        if k.lower() not in names]
        start_response("%d %s" % (resp.status, HTTPStatus(resp.status).phrase), headers)
        return [resp.body]


# ------------------------------------------------------------------- templates

class Templates:
    """``string.Template`` files with auto-escaping.

    Search path order lets a customized site override any built-in template
    by dropping a file of the same name into ``site/templates/``.
    """

    def __init__(self, search_paths):
        self.search_paths = [p for p in search_paths if p and os.path.isdir(p)]
        self._cache: dict = {}

    def _load(self, name: str) -> string.Template:
        if name not in self._cache:
            for base in self.search_paths:
                path = os.path.join(base, name)
                if os.path.isfile(path):
                    with open(path, encoding="utf-8") as fh:
                        self._cache[name] = string.Template(fh.read())
                    break
            else:
                raise FileNotFoundError("template not found: %s" % name)
        return self._cache[name]

    def render(self, name: str, **context) -> Markup:
        safe = {k: escape(v) for k, v in context.items()}
        return Markup(self._load(name).substitute(safe))

    def page(self, title: str, body: Markup, nav: Markup = Markup(""), status: int = 200) -> Response:
        return Response(self.render("base.html", title=title, content=body, nav=nav), status)


# ------------------------------------------------------------------------ CSRF

class Csrf:
    """Double-submit CSRF protection bound to a server secret.

    The browser holds a random ``csrf`` cookie (HttpOnly, SameSite=Strict);
    every form carries HMAC(secret, cookie). A cross-site attacker can
    neither read the cookie nor compute the HMAC.
    """

    COOKIE = "csrf"

    def __init__(self, secret: bytes):
        self.secret = secret

    def _mac(self, value: str) -> str:
        return hmac.new(self.secret, value.encode(), hashlib.sha256).hexdigest()

    def token(self, req: Request, resp_cookies: list) -> str:
        value = req.cookies.get(self.COOKIE, "")
        if len(value) != 43:
            value = secrets.token_urlsafe(32)
            resp_cookies.append((self.COOKIE, value))
        return self._mac(value)

    def valid(self, req: Request) -> bool:
        value = req.cookies.get(self.COOKIE, "")
        supplied = req.form.get("csrf_token", "")
        return len(value) == 43 and hmac.compare_digest(self._mac(value), supplied)


def load_or_create_secret(path: str) -> bytes:
    """Persistent random secret (0600). Created atomically on first use."""
    try:
        with open(path, "rb") as fh:
            data = fh.read()
        if len(data) == 32:
            return data
    except FileNotFoundError:
        pass
    data = secrets.token_bytes(32)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.replace(tmp, path)
    return data


# ---------------------------------------------------------------- static files

_EXTRA_TYPES = {
    ".css": "text/css; charset=utf-8", ".html": "text/html; charset=utf-8",
    ".htm": "text/html; charset=utf-8", ".txt": "text/plain; charset=utf-8",
    ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml",
    ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
    ".gif": "image/gif", ".webp": "image/webp", ".ico": "image/x-icon",
    ".woff2": "font/woff2", ".json": "application/json", ".pdf": "application/pdf",
}


class StaticFiles:
    """Serve files from a directory safely (no traversal, no symlink escape,
    no hidden files, no directory listings)."""

    def __init__(self, root: str, max_bytes: int = 10 * 1024 * 1024, index: str = "index.html"):
        self.root = os.path.realpath(root)
        self.max_bytes = max_bytes
        self.index = index

    def resolve(self, rel: str) -> str | None:
        parts = [p for p in rel.split("/") if p]
        if any(p in (".", "..") or p.startswith(".") or "\x00" in p or "\\" in p for p in parts):
            return None
        path = os.path.realpath(os.path.join(self.root, *parts))
        if os.path.isdir(path):
            # Resolve the index too: it could itself be a symlink pointing out.
            path = os.path.realpath(os.path.join(path, self.index))
        if path != self.root and not path.startswith(self.root + os.sep):
            return None
        try:
            if not stat.S_ISREG(os.stat(path).st_mode):     # no devices, FIFOs, sockets
                return None
        except OSError:
            return None
        return path

    def response(self, rel: str) -> Response | None:
        path = self.resolve(rel)
        if path is None:
            return None
        ext = os.path.splitext(path)[1].lower()
        ctype = _EXTRA_TYPES.get(ext) or mimetypes.guess_type(path)[0] or "application/octet-stream"
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            return None
        with os.fdopen(fd, "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                return None
            data = fh.read(self.max_bytes + 1)      # bounded even if it grew
        if len(data) > self.max_bytes:
            return None
        resp = Response(data, 200, ctype)
        resp.set_header("Cache-Control", "max-age=300")
        return resp
