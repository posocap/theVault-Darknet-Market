"""Entry point: ``onionlab-app --config /etc/onionlab/app.ini``."""

from __future__ import annotations

import argparse
import os
import sys

from . import __version__
from .config import ConfigError, build
from .server import Limits, run


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="onionlab-app")
    parser.add_argument("--config", default="/etc/onionlab/app.ini")
    parser.add_argument("--site-dir", default="/usr/local/lib/onionlab/site")
    parser.add_argument("--state-dir", default=os.environ.get("STATE_DIRECTORY", "/var/lib/onionlab-app"))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, help="override [app] port (e.g. for previews)")
    parser.add_argument("--socket", help="listen on this Unix socket only (installed mode)")
    parser.add_argument("--socket-group", help="group allowed to connect to --socket")
    parser.add_argument("--no-proxy-protocol", action="store_true",
                        help="ignore [app] proxy_protocol (local previews)")
    parser.add_argument("--check", action="store_true",
                        help="validate configuration and plugins, then exit")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)

    if args.host not in ("127.0.0.1", "localhost"):
        parser.error("refusing to listen on a non-loopback address")
    # systemd may pass several state dirs separated by ':'; we use the first.
    state_dir = args.state_dir.split(":")[0]
    try:
        wsgi_app, cfg = build(args.config, args.site_dir, state_dir)
        values = {"max_connections": (cfg.getint("max_connections"), 1, 4096),
                  "rate_per_second": (cfg.getfloat("rate_per_second"), 0.1, 1000),
                  "rate_burst": (cfg.getfloat("rate_burst"), 1, 10000),
                  "max_body_bytes": (cfg.getint("max_body_bytes"), 1024, 8 * 1024 * 1024)}
        for name, (value, low, high) in values.items():
            if not low <= value <= high:
                raise ConfigError("[app] %s must be between %s and %s" % (name, low, high))
        limits = Limits(max_connections=values["max_connections"][0],
                        rate_per_second=values["rate_per_second"][0],
                        rate_burst=values["rate_burst"][0],
                        max_body_bytes=values["max_body_bytes"][0])
        port = args.port if args.port is not None else cfg.getint("port")
        proxy = cfg.getboolean("proxy_protocol") and not args.no_proxy_protocol
    except (ConfigError, ValueError, OSError) as exc:
        sys.stderr.write("configuration error: %s\n" % exc)
        return 2
    if args.check:
        print("configuration OK (site=%s)" % cfg.get("site"))
        return 0
    run(wsgi_app, "127.0.0.1" if args.host == "localhost" else args.host, port, limits, proxy,
        args.socket, args.socket_group)
    return 0


if __name__ == "__main__":
    sys.exit(main())
