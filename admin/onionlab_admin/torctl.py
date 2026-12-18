"""Minimal Tor control-protocol client over the instance's unix control socket.

Used by the installer, status, watchdog and client-auth commands. Nothing
here generates network traffic: every query is answered by the local tor
process from its own state (no self-connections through the onion — those
create a regular, observable circuit pattern from the service itself).
"""

from __future__ import annotations

import hashlib
import hmac
import os
import pwd
import stat
import re
import select
import socket
import time

from .common import CONTROL_SOCKET, COOKIE_PATH, TOR_USER, Fatal


class ControlError(Exception):
    pass


class ControlTimeout(ControlError):
    pass


MAX_LINE = 64 * 1024          # bytes in one control line
MAX_REPLY = 4 * 1024 * 1024   # bytes in one reply
MAX_EVENTS = 1000             # queued asynchronous events (each <= MAX_LINE)


class TorControl:
    def __init__(self, path: str = CONTROL_SOCKET, timeout: float = 10.0,
                 cookie_path: str = COOKIE_PATH, cookie_owner: str = TOR_USER):
        """``cookie_path``/``cookie_owner`` are pinned per tor instance: the
        controller never opens a path the peer names (it runs as root and
        the peer may be a less privileged, compromised tor)."""
        self.path = path
        self.cookie_path = cookie_path
        self.cookie_owner = cookie_owner
        self.timeout = timeout
        self.sock: socket.socket | None = None
        self._buf = bytearray()
        self._events: list = []
        self._reply_deadline = None
        self._reply_bytes = 0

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
                if self._reply_deadline is not None:
                    # Every byte of a reply counts, data blocks included.
                    self._reply_bytes += len(line)
                    if self._reply_bytes > MAX_REPLY:
                        raise ControlError("tor sent an oversized reply")
                return line.decode("utf-8", "replace").rstrip("\r\n")
            if len(self._buf) > MAX_LINE:
                raise ControlError("tor sent an over-long control line")
            if self._reply_deadline is not None:
                deadline = min(deadline, self._reply_deadline)
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.sock], [], [], remaining)[0]:
                raise ControlTimeout("timed out waiting for tor")
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ControlError("tor closed the control connection")
            self._buf += chunk

    def _reply(self) -> list:
        """Read one reply; return list of (status, kind, text). Queues async
        events. Bounded in time, size and queued events, so a misbehaving
        (or compromised) tor cannot hang or exhaust the root process."""
        lines, size = [], 0
        self._reply_deadline = time.monotonic() + max(self.timeout, 30.0)
        self._reply_bytes = 0
        try:
            return self._reply_lines(lines, size)
        finally:
            self._reply_deadline = None

    def _reply_lines(self, lines: list, size: int) -> list:
        while True:
            line = self._readline()
            size += len(line)
            if size > MAX_REPLY or len(self._events) > MAX_EVENTS:
                raise ControlError("tor sent an oversized reply")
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
        data, size = [], 0
        while True:
            line = self._readline()
            if line == ".":
                return data
            size += len(line)
            if size > MAX_REPLY:
                raise ControlError("tor sent an oversized data block")
            data.append(line[1:] if line.startswith("..") else line)

    def command(self, line: str) -> list:
        self._send(line)
        return self._reply()

    def _read_cookie(self) -> bytes:
        try:
            fd = os.open(self.cookie_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError as exc:
            raise ControlError("cannot open tor control cookie: %s" % exc)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size != 32 \
                    or st.st_uid != pwd.getpwnam(self.cookie_owner).pw_uid:
                raise ControlError("tor control cookie %s is not a 32-byte file owned by %s"
                                   % (self.cookie_path, self.cookie_owner))
            cookie = os.read(fd, 33)
        except KeyError:
            raise ControlError("no user %s" % self.cookie_owner)
        finally:
            os.close(fd)
        if len(cookie) != 32:
            raise ControlError("tor control cookie has the wrong size")
        return cookie

    def _authenticate(self) -> None:
        """SAFECOOKIE: prove knowledge of the cookie without sending it, and
        make tor prove it too (control-spec AUTHCHALLENGE)."""
        info = " ".join(t for _s, _k, t in self.command("PROTOCOLINFO 1"))
        methods = re.search(r"METHODS=(\S+)", info)
        if not methods or "SAFECOOKIE" not in methods.group(1).split(","):
            raise ControlError("tor does not offer SAFECOOKIE authentication")
        cookie = self._read_cookie()
        client_nonce = os.urandom(32)
        reply = " ".join(t for _s, _k, t in
                         self.command("AUTHCHALLENGE SAFECOOKIE " + client_nonce.hex()))
        match = re.search(r"SERVERHASH=([0-9A-Fa-f]{64}) SERVERNONCE=([0-9A-Fa-f]{64})", reply)
        if not match:
            raise ControlError("unexpected AUTHCHALLENGE reply")
        server_hash, server_nonce = bytes.fromhex(match.group(1)), bytes.fromhex(match.group(2))
        message = cookie + client_nonce + server_nonce
        expected = hmac.new(b"Tor safe cookie authentication server-to-controller hash",
                            message, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, server_hash):
            raise ControlError("tor failed to prove it knows the control cookie")
        client_hash = hmac.new(b"Tor safe cookie authentication controller-to-server hash",
                               message, hashlib.sha256).digest()
        self.command("AUTHENTICATE " + client_hash.hex())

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
    def wait_for_upload(self, address: str, deadline: float, progress=None, trigger=None,
                        all_dirs: bool = False) -> bool:
        """Wait until tor reports HS_DESC UPLOADED for ``address``.

        ``all_dirs``: wait until every upload tor started has finished
        (UPLOADED or FAILED) and none has started for 10 s, with at least one
        success. Needed after an access change: until then some directories
        still hand out the previous descriptor. ``self.upload_stats`` is set
        to (uploaded, failed).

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
        # Pending uploads per directory: tor uploads two descriptors (this and
        # the next time period) and one directory can receive both, while the
        # UPLOADED/FAILED events name only the directory. So count, not a set.
        # Event fields (tor 0.4.x): HS_DESC <action> <address> <auth> <hsdir> ...
        pending: dict = {}
        uploaded, failed, last_event = 0, 0, time.monotonic()
        self.upload_stats = (0, 0)
        try:
            while time.monotonic() < deadline:
                while self._events:
                    event = self._events.pop(0)[0].split(" ")
                    if len(event) < 3 or event[0] != "HS_DESC" or event[2] != onion:
                        continue
                    hsdir = event[4] if len(event) > 4 else ""
                    if event[1] == "UPLOAD":
                        pending[hsdir] = pending.get(hsdir, 0) + 1
                        last_event = time.monotonic()
                    elif event[1] in ("UPLOADED", "FAILED"):
                        if pending.get(hsdir, 0) > 1:
                            pending[hsdir] -= 1
                        else:
                            pending.pop(hsdir, None)
                        last_event = time.monotonic()
                        if event[1] == "UPLOADED":
                            uploaded += 1
                        else:
                            failed += 1
                        self.upload_stats = (uploaded, failed)
                        if event[1] == "UPLOADED" and not all_dirs:
                            return True
                quiet = time.monotonic() - last_event
                if all_dirs and uploaded and not pending and quiet >= 10:
                    return True
                if all_dirs and failed and not uploaded and not pending and quiet >= 30:
                    return False        # every upload failed: say so now, not at the deadline
                try:
                    line = self._readline(min(5.0, max(0.1, deadline - time.monotonic())))
                except ControlTimeout:
                    if progress and time.monotonic() - last_report > 15:
                        last_report = time.monotonic()
                        progress(self)
                    continue
                if line.startswith("650"):
                    self._events.append([line[4:]])
                    del self._events[:-MAX_EVENTS]
            if all_dirs and uploaded:
                # Tor does not always report the result of every upload;
                # unconfirmed ones count as not accepted.
                self.upload_stats = (uploaded, failed + sum(pending.values()))
                return True
            return False
        finally:
            if self.sock is not None:
                try:
                    self.command("SETEVENTS")
                except (ControlError, OSError):   # tor already closed the connection
                    pass


def wait_published(address: str, deadline: float, progress=None) -> bool:
    """Wait until tor reports ``address`` UPLOADED, surviving tor restarts
    (watchdog, systemd Restart=) in the meantime: reconnect and keep
    waiting. Only an upload event counts: a descriptor merely held locally
    is not proof of publication (False then, never a false success)."""
    last = None
    while time.monotonic() < deadline:
        try:
            with TorControl() as ctl:
                return ctl.wait_for_upload(address, deadline, progress)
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
