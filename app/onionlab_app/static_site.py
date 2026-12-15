"""Serve a plain static website (``[app] site = static``).

Files come from ``<site dir>/<static_root>`` (default ``site/static``).
Directories serve their ``index.html``; nothing else is listed. A
``404.html`` at the root is used for missing pages if present.
"""

from __future__ import annotations

import os

from .web import Response, Router, StaticFiles, WsgiApp, text_response


def create_app(ctx):
    root = os.path.join(ctx.site_dir, ctx.config.get("app", "static_root", fallback="static"))
    if not os.path.isdir(root):
        raise FileNotFoundError("static site directory not found: %s" % root)
    files = StaticFiles(root)
    router = Router()

    def not_found(req):
        page = files.resolve("404.html")
        if page:
            with open(page, "rb") as fh:
                return Response(fh.read(), 404)
        return text_response("404 Not Found\n", 404)

    def serve(req):
        resp = files.response(req.path)
        return resp if resp is not None else not_found(req)

    router.add_prefix("/", serve)
    router.not_found = not_found
    return WsgiApp(router, ctx.security_headers)
