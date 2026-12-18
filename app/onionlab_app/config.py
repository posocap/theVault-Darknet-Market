"""Configuration loading and plugin wiring for the app.

The same onionlab.ini drives the admin tooling ([tor], [host]) and the app
([app], [captcha], [auth]). Plugins are named either by a built-in short
name or by ``module:attribute``; custom modules live in the site directory,
which is put on ``sys.path``.
"""

from __future__ import annotations

import configparser
import importlib
import os
import sys
from dataclasses import dataclass, field

from . import auth as auth_pkg
from . import captcha as captcha_pkg
from .web import DEFAULT_SECURITY_HEADERS, Csrf, Templates, load_or_create_secret

PACKAGE_DIR = os.path.dirname(os.path.abspath(__file__))

APP_DEFAULTS = {
    "site": "demo",
    "title": "Welcome",
    "static_root": "static",
    "port": "8085",
    "proxy_protocol": "yes",
    "max_connections": "128",
    "rate_per_second": "10",
    "rate_burst": "40",
    "max_body_bytes": "65536",
    "content_security_policy": "",
}

BUILTIN_SITES = {
    "demo": "onionlab_app.site:create_app",
    "static": "onionlab_app.static_site:create_app",
}


class ConfigError(Exception):
    pass


def read_config(path: str | None) -> configparser.ConfigParser:
    parser = configparser.ConfigParser(interpolation=None)
    parser.read_dict({"app": APP_DEFAULTS, "captcha": {"provider": "circle"},
                      "auth": {"backend": "sqlite"}})
    if path:
        if not os.path.isfile(path):
            raise ConfigError("config file not found: %s" % path)
        with open(path, encoding="utf-8") as fh:
            parser.read_file(fh)
    return parser


def import_object(spec: str, builtins: dict | None = None):
    spec = (builtins or {}).get(spec, spec)
    module_name, sep, attr = spec.partition(":")
    if not sep or not module_name or not attr:
        raise ConfigError("expected 'module:attribute', got %r" % spec)
    try:
        module = importlib.import_module(module_name)
        return getattr(module, attr)
    except (ImportError, AttributeError) as exc:
        raise ConfigError("cannot load %r: %s" % (spec, exc)) from exc


def _options(parser, section: str, skip: str) -> dict:
    return {k: v for k, v in parser.items(section) if k != skip} if parser.has_section(section) else {}


@dataclass
class Context:
    """Everything a site factory receives: ``create_app(ctx) -> WSGI app``."""
    config: configparser.ConfigParser
    site_dir: str
    state_dir: str
    title: str
    captcha: object
    auth: object
    templates: Templates
    csrf: Csrf
    security_headers: tuple = field(default=DEFAULT_SECURITY_HEADERS)

    def static_dirs(self) -> list:
        return [os.path.join(self.site_dir, "static"), os.path.join(PACKAGE_DIR, "static")]


def build(config_path: str | None, site_dir: str, state_dir: str):
    """Return (wsgi_app, app_section) from the config."""
    parser = read_config(config_path)
    if os.path.isdir(site_dir) and site_dir not in sys.path:
        sys.path.insert(0, site_dir)
    os.makedirs(state_dir, exist_ok=True)

    app_cfg = parser["app"]
    captcha_cls = import_object(parser.get("captcha", "provider"), captcha_pkg.BUILTIN)
    auth_cls = import_object(parser.get("auth", "backend"), auth_pkg.BUILTIN)
    captcha_options = _options(parser, "captcha", "provider")
    image = captcha_options.get("background_image", "").strip()
    if image and not os.path.isabs(image):
        # Relative to site/, which install.sh deploys with the app.
        captcha_options["background_image"] = os.path.join(site_dir, image)
    captcha = captcha_cls(captcha_options, state_dir)
    auth = auth_cls(_options(parser, "auth", "backend"), state_dir)
    for name in ("challenge", "verify", "routes"):
        if not callable(getattr(captcha, name, None)):
            raise ConfigError("captcha provider lacks method %s()" % name)
    for name in ("register", "authenticate", "create_session", "session_user", "end_session"):
        if not callable(getattr(auth, name, None)):
            raise ConfigError("auth backend lacks method %s()" % name)

    headers = DEFAULT_SECURITY_HEADERS
    csp = app_cfg.get("content_security_policy", "").strip()
    if csp:
        headers = tuple((k, csp if k == "Content-Security-Policy" else v) for k, v in headers)

    ctx = Context(
        config=parser, site_dir=site_dir, state_dir=state_dir,
        title=app_cfg.get("title", "Welcome"),
        captcha=captcha, auth=auth,
        templates=Templates([os.path.join(site_dir, "templates"),
                             os.path.join(PACKAGE_DIR, "templates")]),
        csrf=Csrf(load_or_create_secret(os.path.join(state_dir, "csrf.key"))),
        security_headers=headers,
    )
    factory = import_object(app_cfg.get("site", "demo"), BUILTIN_SITES)
    try:
        return factory(ctx), app_cfg
    except ValueError as exc:          # a site's own settings check (e.g. [auth] login)
        raise ConfigError(str(exc)) from exc
