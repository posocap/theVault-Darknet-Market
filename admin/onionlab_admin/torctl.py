"""Minimal Tor control-protocol client over the instance's unix control socket.

Used by the installer, status, watchdog and client-auth commands. Nothing
here generates network traffic: every query is answered by the local tor
process from its own state (no self-connections through the onion — those
create a regular, observable circuit pattern from the service itself).
"""

from __future__ import annotations

import re
import select
import socket
import time

from .common import CONTROL_SOCKET, Fatal


class ControlError(Exception):
    pass


class ControlTimeout(ControlError):
    pass


class TorControl:
    def __init__(self, path: str = CONTROL_SOCKET, timeout: float = 10.0):
        self.path = path
        self.timeout = timeout
        self.sock: socket.socket | None = None
        self._buf = bytearray()
        self._events: list = []

    # ------------------------------------------------------------ plumbing
    def __enter__(self) -> "TorControl":
        self.connect()
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self.path)
        except OSError as exc:
            sock.close()
            raise ControlError("cannot connect to tor control socket %s: %s" % (self.path, exc))
        self.sock = sock
        self._authenticate()

    def close(self) -> None:
        if self.sock:
            self.sock.close()
        self.sock = None

    def _send(self, line: str) -> None:
        assert self.sock is not None
        self.sock.sendall((line + "\r\n").encode("ascii"))

    def _readline(self, timeout: float | None = None) -> str:
        """One CRLF-terminated line. Own buffering + select() so a timeout
        leaves the connection usable (socket.makefile does not)."""
        assert self.sock is not None
        deadline = time.monotonic() + (self.timeout if timeout is None else timeout)
        while True:
            idx = self._buf.find(b"\n")
            if idx >= 0:
                line = bytes(self._buf[:idx + 1])
                del self._buf[:idx + 1]
                return line.decode("utf-8", "replace").rstrip("\r\n")
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.sock], [], [], remaining)[0]:
                raise ControlTimeout("timed out waiting for tor")
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ControlError("tor closed the control connection")
            self._buf += chunk

    def _reply(self) -> list:
        """Read one reply; return list of (status, kind, text). Queues async events."""
        lines = []
        while True:
            line = self._readline()
            status, kind, text = line[:3], line[3:4], line[4:]
            if status == "650":
                event = [text]
                if kind == "+":
                    event.extend(self._read_data())
                if kind in (" ", "+"):
                    self._events.append(event)
                continue
            if kind == "+":
                lines.append((status, "+", text + "\n" + "\n".join(self._read_data())))
            else:
                lines.append((status, kind, text))
            if kind == " ":
                break
        if not lines[-1][0].startswith("2"):
            raise ControlError("%s %s" % (lines[-1][0], lines[-1][2]))
        return lines

    def _read_data(self) -> list:
        data = []
        while True:
            line = self._readline()
            if line == ".":
                return data
            data.append(line[1:] if line.startswith("..") else line)

    def command(self, line: str) -> list:
        self._send(line)
        return self._reply()

    def _authenticate(self) -> None:
        info = " ".join(t for _s, _k, t in self.command("PROTOCOLINFO 1"))
        match = re.search(r'COOKIEFILE="((?:[^"\\]|\\.)*)"', info)
        if not match:
            raise ControlError("tor does not offer cookie authentication")
        try:
            with open(match.group(1).replace('\\"', '"').replace("\\\\", "\\"), "rb") as fh:
                cookie = fh.read()
        except OSError as exc:
            raise ControlError("cannot read tor control cookie: %s" % exc)
        self.command("AUTHENTICATE " + cookie.hex())

    # ------------------------------------------------------------ queries
    def getinfo(self, *keys: str) -> dict:
        result = {}
        for _status, kind, text in self.command("GETINFO " + " ".join(keys)):
            key, sep, value = text.partition("=")
            if sep and (kind in ("-", "+") or key in keys):
                result[key] = value.lstrip("\n") if kind == "+" else value
        return result

    def getconf(self, key: str) -> list:
        values = []
        for _status, _kind, text in self.command("GETCONF " + key):
            name, sep, value = text.partition("=")
            if name.lower() == key.lower():
                values.append(value if sep else "")
        return values

    def bootstrap_progress(self) -> tuple:
        phase = self.getinfo("status/bootstrap-phase").get("status/bootstrap-phase", "")
        progress = re.search(r"PROGRESS=(\d+)", phase)
        summary = re.search(r'SUMMARY="([^"]*)"', phase)
        return (int(progress.group(1)) if progress else 0, summary.group(1) if summary else phase)

    def version(self) -> str:
        return self.getinfo("version").get("version", "").split(" ")[0]

    def has_descriptor(self, address: str) -> bool:
        key = "hs/service/desc/id/" + address.replace(".onion", "")
        try:
            return "hs-descriptor 3" in self.getinfo(key).get(key, "")
        except ControlError:
            return False

    def signal(self, name: str) -> None:
        self.command("SIGNAL " + name)

    # ------------------------------------------------------------ events
    def wait_for_upload(self, address: str, deadline: float, progress=None, trigger=None) -> bool:
        """Wait until tor reports HS_DESC UPLOADED for ``address``.

        ``trigger`` (e.g. a reload) runs only after the event subscription is
        in place, so the upload cannot be missed. Without a trigger, call this
        right after starting tor: it cannot upload before it has bootstrapped.
        Returns False on timeout.
        """
        onion = address.replace(".onion", "")
        self.command("SETEVENTS HS_DESC")
        if trigger is not None:
            trigger(self)
        last_report = 0.0
        try:
            while time.monotonic() < deadline:
                while self._events:
                    event = self._events.pop(0)[0].split(" ")
                    if len(event) >= 3 and event[0] == "HS_DESC" and event[1] == "UPLOADED" \
                            and event[2] == onion:
                        return True
                try:
                    line = self._readline(min(5.0, max(0.1, deadline - time.monotonic())))
                except ControlTimeout:
                    if progress and time.monotonic() - last_report > 15:
                        last_report = time.monotonic()
                        progress(self)
                    continue
                if line.startswith("650"):
                    self._events.append([line[4:]])
            return False
        finally:
            if self.sock is not None:
                try:
                    self.command("SETEVENTS")
                except (ControlError, OSError):   # tor already closed the connection
                    pass


def wait_published(address: str, deadline: float, progress=None) -> bool:
    """Wait until ``address`` is uploaded, surviving tor restarts (watchdog,
    systemd Restart=) in the meantime: reconnect and keep waiting. If the
    upload event fell into a reconnect gap, a descriptor tor holds at the
    deadline counts as published."""
    last = None
    while time.monotonic() < deadline:
        try:
            with TorControl() as ctl:
                if ctl.wait_for_upload(address, deadline, progress):
                    return True
                return ctl.has_descriptor(address)
        except (ControlError, OSError) as exc:
            last = exc
            time.sleep(2)
    if last is not None:
        raise ControlError(str(last))
    return False


def connect_or_fatal() -> TorControl:
    try:
        return TorControl().__enter__()
    except ControlError as exc:
        raise Fatal(str(exc))
