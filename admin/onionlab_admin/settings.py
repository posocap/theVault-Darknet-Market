"""onionlab.ini handling for the admin side ([tor], [host], and the bits of
[app] the admin needs). The app reads the same file for [app]/[captcha]/[auth]."""

from __future__ import annotations

import configparser
import io

from .common import Fatal

DEFAULTS = {
    "app": {"port": "8085", "proxy_protocol": "yes"},
    "tor": {"pow": "auto", "max_streams": "32", "bridges": "none", "bridge_lines": ""},
    "host": {"firewall": "yes", "allow_ports": "",
             "auto_updates": "yes", "updates_via_tor": "yes", "kernel_hardening": "yes",
             "volatile_logs": "yes", "time_sync": "yes", "tor_repo": "yes",
             "allow_relay_host": "no"},
}


class Settings:
    def __init__(self, parser: configparser.ConfigParser):
        self.parser = parser

    @classmethod
    def load(cls, path: str | None) -> "Settings":
        parser = configparser.ConfigParser(interpolation=None)
        parser.read_dict(DEFAULTS)
        if path:
            try:
                with open(path, encoding="utf-8") as fh:
                    parser.read_file(fh)
            except FileNotFoundError:
                raise Fatal("configuration file not found: %s" % path)
            except configparser.Error as exc:
                raise Fatal("invalid configuration %s: %s" % (path, exc))
        settings = cls(parser)
        settings.validate()
        return settings

    def _bool(self, section: str, key: str) -> bool:
        try:
            return self.parser.getboolean(section, key)
        except ValueError:
            raise Fatal("[%s] %s must be yes or no" % (section, key))

    def _int(self, section: str, key: str, low: int, high: int) -> int:
        try:
            value = self.parser.getint(section, key)
        except ValueError:
            raise Fatal("[%s] %s must be a number" % (section, key))
        if not low <= value <= high:
            raise Fatal("[%s] %s must be between %d and %d" % (section, key, low, high))
        return value

    def validate(self) -> None:
        from .host import parse_port_spec
        self.app_port
        self.max_streams
        for key in ("firewall", "auto_updates", "updates_via_tor", "kernel_hardening",
                    "volatile_logs", "time_sync", "tor_repo",
                    "allow_relay_host"):
            self._bool("host", key)
        self._bool("app", "proxy_protocol")
        if self.parser.has_option("host", "ssh_hardening") and \
                self.parser.get("host", "ssh_hardening").strip().lower() in ("no", "false", "0", "off"):
            raise Fatal("[host] ssh_hardening = no is no longer supported: onionlab always enforces "
                        "key-only SSH logins. Remove that line from onionlab.ini.")
        if self.parser.get("tor", "pow").lower() not in ("auto", "yes", "no"):
            raise Fatal("[tor] pow must be auto, yes or no")
        if self.bridges_mode not in ("none", "auto", "manual"):
            raise Fatal("[tor] bridges must be none, auto or manual")
        if self.bridges_mode == "manual":
            from .bridges import parse_line
            if not self.bridge_lines:
                raise Fatal("[tor] bridges = manual needs [tor] bridge_lines")
            for line in self.bridge_lines:
                if parse_line(line) is None:
                    raise Fatal("[tor] invalid bridge line (obfs4/webtunnel only): %s" % line[:80])
        for spec in self.allow_ports_raw:
            parse_port_spec(spec)

    # ------------------------------------------------------------ accessors
    @property
    def app_port(self) -> int:
        return self._int("app", "port", 1024, 65535)

    @property
    def proxy_protocol(self) -> bool:
        return self._bool("app", "proxy_protocol")

    @property
    def max_streams(self) -> int:
        return self._int("tor", "max_streams", 1, 65535)

    @property
    def pow_mode(self) -> str:
        return self.parser.get("tor", "pow").lower()

    @property
    def bridges_mode(self) -> str:
        return self.parser.get("tor", "bridges").strip().lower()

    @property
    def bridge_lines(self) -> list:
        return [l.strip() for l in self.parser.get("tor", "bridge_lines").splitlines() if l.strip()]

    @property
    def allow_ports_raw(self) -> list:
        raw = self.parser.get("host", "allow_ports")
        return [p for p in raw.replace(",", " ").split() if p]

    @property
    def allow_ports(self) -> list:
        from .host import parse_port_spec
        return [parse_port_spec(p) for p in self.allow_ports_raw]

    def host(self, key: str) -> bool:
        return self._bool("host", key)

    def set(self, section: str, key: str, value: str) -> None:
        if not self.parser.has_section(section):
            self.parser.add_section(section)
        self.parser.set(section, key, value)

    def dump(self) -> str:
        buf = io.StringIO()
        buf.write("# Installed by onionlab. Edit your copy in the repository's config/\n"
                  "# directory (or run wizard.py) and re-run install.sh to change it.\n\n")
        self.parser.write(buf)
        return buf.getvalue()
