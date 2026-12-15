"""Captcha providers.

Interface (implement these three methods to plug in your own captcha and
point ``[captcha] provider`` in onionlab.ini at ``yourmodule:YourClass``):

    class MyCaptcha:
        def __init__(self, options: dict, state_dir: str): ...
        def challenge(self) -> web.Markup:
            '''HTML fragment placed inside the <form>: the puzzle plus its
            input fields. Called once per rendered form.'''
        def verify(self, form: dict) -> bool:
            '''Check the submitted form fields. Must be single-use: a
            solved challenge cannot be replayed.'''
        def routes(self) -> dict:
            '''Extra GET routes as {path_prefix: handler(request) -> Response}
            (e.g. an image endpoint). Return {} if none.'''

Built-in providers: ``circle`` (click the open shape), ``simple`` (type the
characters) and ``none``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os

from ..web import Markup


def install_secret(state_dir: str | None) -> bytes:
    """A random secret created once per installation (kept in the app's
    state directory). Built-in captchas derive their look, URL path and form
    field names from it, so two sites using this software do not share a
    recognisable fingerprint."""
    if state_dir:
        path = os.path.join(state_dir, "captcha-style.key")
        try:
            with open(path, "rb") as fh:
                data = fh.read()
            if len(data) == 32:
                return data
        except OSError:
            pass
        data = os.urandom(32)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            return data
        except OSError:
            pass
    return os.urandom(32)          # not persistable: random for this run


def token(secret: bytes, label: str, length: int = 8) -> str:
    """A stable, install-specific identifier (letters and digits, starting
    with a letter) for ``label``."""
    digest = hmac.new(secret, label.encode(), hashlib.sha256).digest()
    text = base64.b32encode(digest).decode().lower().rstrip("=")
    return "abcdefghijklmnopqrstuvwxyz"[digest[0] % 26] + text[:length - 1]


class NoCaptcha:
    """Disables the captcha (forms are accepted without a challenge)."""

    def __init__(self, options: dict, state_dir: str):
        pass

    def challenge(self) -> Markup:
        return Markup("")

    def verify(self, form: dict) -> bool:
        return True

    def routes(self) -> dict:
        return {}


BUILTIN = {
    "none": "onionlab_app.captcha:NoCaptcha",
    "simple": "onionlab_app.captcha.simple:SimpleImageCaptcha",
    "circle": "onionlab_app.captcha.circle:OpenCircleCaptcha",
}
