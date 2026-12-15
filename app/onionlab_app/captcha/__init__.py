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

Built-in providers: ``simple`` (image captcha, below) and ``none``.
"""

from __future__ import annotations

from ..web import Markup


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
}
