"""Hardened minimal HTTP/1.1 server for a WSGI application.

Built for one job: sit behind a Tor onion service on a Unix socket only tor
can open (a loopback TCP port is used only for local previews). It is not a
general-purpose web server; if you outgrow it, run your WSGI app under a
production server (e.g. gunicorn) instead — see README "Customizing".

Design:
  * One request per connection (``Connection: close``). Tor Browser opens a
    few parallel streams per circuit; keep-alive buys little over a
    rendezvous circuit and complicates every limit below.
  * Every connection has a hard total deadline for reading the request
    head and body (defeats slowloris-style trickling, which is cheap for an
    attacker over Tor).
  * Bounded concurrency: past ``max_connections`` new connections are
    closed immediately instead of queueing threads without limit.
  * Optional PROXY protocol v1 (tor's ``HiddenServiceExportCircuitID
    haproxy``) tells us which rendezvous circuit a request came from, so
    rate limiting can be per circuit — the closest thing an onion service
    has to a per-client identity.
  * No ``Server`` or ``Date`` response headers: no software banner and no
    clock-skew fingerprint (clock skew can link an onion service to a host).
  * No access logging. Errors go to stderr (the journal) without request
    details.
"""

from __future__ import annotations

import collections
import io
import grp
import ipaddress
import os
import re
import signal
import stat
import socket
import sys
import threading
import time
import traceback
import urllib.parse
from http import HTTPStatus

ALLOWED_METHODS = frozenset({"GET", "HEAD", "POST"})
STRIPPED_RESPONSE_HEADERS = frozenset({"server", "date", "connection", "content-length",
                                       "transfer-encoding", "keep-alive"})
_TOKEN_CHARS = frozenset(
    "!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")


class Limits:
    """Tunable limits. Defaults suit a small site over Tor."""

    def __init__(self, max_connections: int = 128, head_timeout: float = 10.0,
                 body_timeout: float = 15.0, write_timeout: float = 20.0,
                 max_head_bytes: int = 16384, max_headers: int = 64,
                 max_target_bytes: int = 4096, max_body_bytes: int = 65536,
                 rate_per_second: float = 10.0, rate_burst: float = 40.0,
                 max_response_bytes: int = 8 * 1024 * 1024, max_per_circuit: int = 8):
        self.max_connections = max_connections
        self.head_timeout = head_timeout
        self.body_timeout = body_timeout
        self.write_timeout = write_timeout
        self.max_head_bytes = max_head_bytes
        self.max_headers = max_headers
        self.max_target_bytes = max_target_bytes
        self.max_body_bytes = max_body_bytes
        self.rate_per_second = rate_per_second
        self.rate_burst = rate_burst
        self.max_response_bytes = max_response_bytes
        # Concurrent connections one Tor circuit may hold (the rest of the
        # slots stay available to everyone else).
        self.max_per_circuit = max_per_circuit


class HttpError(Exception):
    def __init__(self, status: int, close_silently: bool = False):
        super().__init__(status)
        self.status = status
        self.close_silently = close_silently


class RateLimiter:
    """Token bucket per key (circuit id), LRU-bounded so it cannot grow forever."""

    def __init__(self, rate: float, burst: float, max_keys: int = 20000):
        self.rate = rate
        self.burst = burst
        self.max_keys = max_keys
        self._buckets: "collections.OrderedDict[object, list]" = collections.OrderedDict()
        self._lock = threading.Lock()

    def allow(self, key: object) -> bool:
        if self.rate <= 0:
            return True
        now = time.monotonic()
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = [self.burst, now]
                self._buckets[key] = bucket
                if len(self._buckets) > self.max_keys:
                    self._buckets.popitem(last=False)
            else:
                self._buckets.move_to_end(key)
                tokens = min(self.burst, bucket[0] + (now - bucket[1]) * self.rate)
                bucket[0], bucket[1] = tokens, now
            if bucket[0] >= 1.0:
                bucket[0] -= 1.0
                return True
            return False


def parse_proxy_v1(line: bytes):
    """Parse a PROXY protocol v1 line (without CRLF).

    Tor (HiddenServiceExportCircuitID haproxy) sends e.g.
    ``PROXY TCP6 fc00:dead:beef:4dad::0:2a ::1 65535 42``; the global circuit
    id is the low 32 bits of the source address. Returns the circuit id
    (int) or None for ``PROXY UNKNOWN``. Raises ValueError if malformed.
    """
    parts = line.decode("ascii").split(" ")
    if parts[0] != "PROXY" or len(parts) < 2:
        raise ValueError("not a PROXY line")
    if parts[1] == "UNKNOWN":
        return None
    if parts[1] not in ("TCP4", "TCP6") or len(parts) != 6:
        raise ValueError("malformed PROXY line")
    src = ipaddress.ip_address(parts[2])
    ipaddress.ip_address(parts[3])
    for port in parts[4:6]:
        if not port.isdigit() or not 0 <= int(port) <= 65535:
            raise ValueError("bad PROXY port")
    if isinstance(src, ipaddress.IPv6Address) and src in ipaddress.ip_network("fc00:dead:beef:4dad::/64"):
        return int(src) & 0xFFFFFFFF
    return int(src)


def _valid_target(target: str) -> bool:
    if not target.startswith("/") or target.startswith("//"):
        return False
    return all(0x21 <= ord(ch) <= 0x7E for ch in target)


def parse_head(head: bytes, limits: Limits):
    """Parse request line + headers. Returns (method, target, version, headers dict)."""
    try:
        text = head.decode("latin-1")
    except UnicodeDecodeError:  # pragma: no cover - latin-1 decodes everything
        raise HttpError(400)
    lines = text.split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3:
        raise HttpError(400)
    method, target, version = parts
    if version not in ("HTTP/1.0", "HTTP/1.1"):
        raise HttpError(505)
    if not method or any(ch not in _TOKEN_CHARS for ch in method):
        raise HttpError(400)
    if method not in ALLOWED_METHODS:
        raise HttpError(501)
    if len(target) > limits.max_target_bytes:
        raise HttpError(414)
    if not _valid_target(target):
        raise HttpError(400)
    headers: dict = {}
    count = 0
    for line in lines[1:]:
        if not line:
            continue
        count += 1
        if count > limits.max_headers:
            raise HttpError(431)
        if line[0] in " \t":  # obsolete line folding: reject (request smuggling vector)
            raise HttpError(400)
        name, sep, value = line.partition(":")
        if not sep or not name or any(ch not in _TOKEN_CHARS for ch in name):
            raise HttpError(400)
        if "_" in name:
            # "X-A" and "X_A" would both become HTTP_X_A for the app: refuse
            # the ambiguity rather than let one shadow the other.
            raise HttpError(400)
        name = name.lower()
        value = value.strip(" \t")
        if any(ord(ch) < 0x20 and ch != "\t" or ord(ch) == 0x7F for ch in value):
            raise HttpError(400)
        if name in headers:
            if name in ("content-length", "host", "transfer-encoding"):
                raise HttpError(400)
            headers[name] = headers[name] + ", " + value
        else:
            headers[name] = value
    if "transfer-encoding" in headers:
        raise HttpError(501)  # no chunked request bodies; forms are small
    if version == "HTTP/1.1" and "host" not in headers:
        raise HttpError(400)
    if "host" in headers and not headers["host"]:
        raise HttpError(400)
    return method, target, version, headers


class Server:
    def __init__(self, app, host: str = "127.0.0.1", port: int = 8085,
                 limits: Limits | None = None, proxy_protocol: bool = False,
                 unix_path: str | None = None, socket_group: str | None = None):
        self.app = app
        self.host = host
        self.port = port
        self.limits = limits or Limits()
        self.proxy_protocol = proxy_protocol
        # Installed mode: tor connects through a Unix socket that only it may
        # open; there is no TCP listener at all, so local users cannot reach
        # the app (or bypass onion client authorization) directly.
        self.unix_path = unix_path
        self.socket_group = socket_group
        self.rate_limiter = RateLimiter(self.limits.rate_per_second, self.limits.rate_burst)
        self._slots = threading.BoundedSemaphore(self.limits.max_connections)
        self._sock: socket.socket | None = None
        self._stopping = threading.Event()
        self._active: dict = {}
        self._active_lock = threading.Lock()

    # ------------------------------------------------------------ lifecycle
    def bind(self) -> None:
        if self.unix_path:
            self._bind_unix()
            return
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.listen(256)
        self.port = sock.getsockname()[1]
        self._sock = sock

    def _bind_unix(self) -> None:
        path = self.unix_path
        try:
            if stat.S_ISSOCK(os.lstat(path).st_mode):
                os.unlink(path)                  # stale socket from a previous run
        except FileNotFoundError:
            pass
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        # 0660 from creation (no chown: the service runs with the socket's
        # group as its primary group, and its syscall filter forbids chown).
        old = os.umask(0o117)
        try:
            sock.bind(path)
        finally:
            os.umask(old)
        if self.socket_group and os.stat(path).st_gid != grp.getgrnam(self.socket_group).gr_gid:
            raise OSError("socket %s is not owned by group %s: run the app with that group"
                          % (path, self.socket_group))
        sock.listen(256)
        self._sock = sock

    def serve_forever(self) -> None:
        if self._sock is None:
            self.bind()
        assert self._sock is not None
        self._sock.settimeout(0.5)
        while not self._stopping.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                if self._stopping.is_set():
                    break
                time.sleep(0.05)  # e.g. EMFILE: back off instead of spinning
                continue
            if not self._slots.acquire(blocking=False):
                _close(conn)  # overloaded: shed load immediately
                continue
            try:
                threading.Thread(target=self._connection, args=(conn,), daemon=True).start()
            except RuntimeError:  # cannot start thread (resource limit)
                self._slots.release()
                _close(conn)
        self._sock.close()

    def shutdown(self) -> None:
        self._stopping.set()

    # ------------------------------------------------------------ per connection
    def _connection(self, conn: socket.socket) -> None:
        try:
            self._handle(conn)
        except Exception:  # never let one connection kill the worker silently
            sys.stderr.write("connection handler error:\n" + traceback.format_exc())
        finally:
            _close(conn)
            self._slots.release()

    def _recv_until(self, conn, buf: bytearray, marker: bytes, deadline: float, limit: int) -> int:
        while True:
            idx = buf.find(marker)
            if idx > limit:
                raise HttpError(431)          # the limit holds however it arrived
            if idx >= 0:
                return idx
            if len(buf) > limit:
                raise HttpError(431)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise HttpError(408, close_silently=True)
            conn.settimeout(remaining)
            try:
                chunk = conn.recv(4096)
            except socket.timeout:
                raise HttpError(408, close_silently=True)
            if not chunk:
                raise HttpError(400, close_silently=True)
            buf += chunk

    def _handle(self, conn: socket.socket) -> None:
        limits = self.limits
        buf = bytearray()
        deadline = time.monotonic() + limits.head_timeout
        circuit_id = None
        method = "GET"
        had_proxy = False
        entered = None
        try:
            if self.proxy_protocol:
                # tor writes the PROXY line first. On the Unix socket it is
                # mandatory; on a TCP preview, clients without it are local.
                end = self._recv_until(conn, buf, b"\r\n", deadline, 108)
                if self.unix_path and not buf.startswith(b"PROXY "):
                    raise HttpError(400, close_silently=True)
                if buf.startswith(b"PROXY "):
                    had_proxy = True
                    try:
                        circuit_id = parse_proxy_v1(bytes(buf[:end]))
                    except ValueError:
                        raise HttpError(400, close_silently=True)
                    del buf[:end + 2]
            # Rate limit and per-circuit concurrency BEFORE spending anything
            # on the request itself.
            key = ("circuit", circuit_id) if circuit_id is not None else \
                ("unknown",) if had_proxy else ("local",)
            if not self.rate_limiter.allow(key):
                raise HttpError(429)
            if not self._enter(key):
                raise HttpError(429)
            entered = key
            end = self._recv_until(conn, buf, b"\r\n\r\n", deadline, limits.max_head_bytes)
            head, body_start = bytes(buf[:end]), bytes(buf[end + 4:])
            method, target, version, headers = parse_head(head, limits)
            body = self._read_body(conn, method, headers, body_start)
        except HttpError as err:
            if not err.close_silently:
                self._send_error(conn, err.status, method)
            self._leave(entered)
            return
        try:
            environ = self._environ(method, target, version, headers, body, circuit_id)
            self._run_app(conn, environ, method)
        finally:
            self._leave(entered)

    def _enter(self, key) -> bool:
        with self._active_lock:
            if self._active.get(key, 0) >= self.limits.max_per_circuit:
                return False
            self._active[key] = self._active.get(key, 0) + 1
            return True

    def _leave(self, key) -> None:
        if key is None:
            return
        with self._active_lock:
            left = self._active.get(key, 1) - 1
            if left > 0:
                self._active[key] = left
            else:
                self._active.pop(key, None)

    def _read_body(self, conn, method: str, headers: dict, start: bytes) -> bytes:
        raw = headers.get("content-length")
        if raw is None:
            if method == "POST":
                raise HttpError(411)
            return b""
        if not re.fullmatch(r"[0-9]{1,12}", raw):
            raise HttpError(400)
        length = int(raw)
        if method != "POST" and length:
            raise HttpError(400)
        if length > self.limits.max_body_bytes:
            raise HttpError(413)
        body = bytearray(start[:length])
        deadline = time.monotonic() + self.limits.body_timeout
        while len(body) < length:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise HttpError(408, close_silently=True)
            conn.settimeout(remaining)
            try:
                chunk = conn.recv(min(65536, length - len(body)))
            except socket.timeout:
                raise HttpError(408, close_silently=True)
            if not chunk:
                raise HttpError(400, close_silently=True)
            body += chunk
        return bytes(body)

    def _environ(self, method, target, version, headers, body, circuit_id) -> dict:
        path, _, query = target.partition("?")
        environ = {
            "REQUEST_METHOD": method,
            "SCRIPT_NAME": "",
            "PATH_INFO": urllib.parse.unquote_to_bytes(path).decode("latin-1"),
            "QUERY_STRING": query,
            "SERVER_NAME": "localhost",
            "SERVER_PORT": str(self.port),
            "SERVER_PROTOCOL": version,
            "REMOTE_ADDR": "127.0.0.1",
            "wsgi.version": (1, 0),
            "wsgi.url_scheme": "http",
            "wsgi.input": io.BytesIO(body),
            "wsgi.errors": sys.stderr,
            "wsgi.multithread": True,
            "wsgi.multiprocess": False,
            "wsgi.run_once": False,
            "onionlab.circuit_id": circuit_id,
        }
        if body:
            environ["CONTENT_LENGTH"] = str(len(body))
        if "content-type" in headers:
            environ["CONTENT_TYPE"] = headers["content-type"]
        for name, value in headers.items():
            if name in ("content-type", "content-length"):
                continue
            environ["HTTP_" + name.upper().replace("-", "_")] = value
        return environ

    def _run_app(self, conn, environ: dict, method: str) -> None:
        state: dict = {}

        def start_response(status, response_headers, exc_info=None):
            if exc_info is not None and state.get("sent"):
                raise exc_info[1].with_traceback(exc_info[2])
            state["status"] = status
            state["headers"] = response_headers

            def write(data):
                state["size"] = state.get("size", 0) + len(data)
                if state["size"] > self.limits.max_response_bytes:
                    raise RuntimeError("response larger than %d bytes"
                                       % self.limits.max_response_bytes)
                state.setdefault("written", []).append(bytes(data))
            return write

        try:
            result = self.app(environ, start_response)
            try:
                chunks, total = list(state.get("written", [])), state.get("size", 0)
                for chunk in result:
                    chunks.append(bytes(chunk))
                    total += len(chunks[-1])
                    if total > self.limits.max_response_bytes:
                        raise RuntimeError("response larger than %d bytes"
                                           % self.limits.max_response_bytes)
            finally:
                if hasattr(result, "close"):
                    result.close()
            if "status" not in state:
                raise RuntimeError("application did not call start_response")
        except Exception:
            sys.stderr.write("application error:\n" + traceback.format_exc())
            self._send_error(conn, 500, method)
            return
        body = b"".join(chunks)
        headers = [(k, v) for k, v in state["headers"]
                   if k.lower() not in STRIPPED_RESPONSE_HEADERS]
        if any(_bad_header(k) or _bad_header(v) for k, v in headers) or \
                _bad_header(str(state["status"])):
            # A line break in a header would let the app (or data it echoes)
            # inject headers or a second response.
            sys.stderr.write("application error: line break in a response header\n")
            self._send_error(conn, 500, method)
            return
        state["sent"] = True
        self._write(conn, state["status"], headers, body, method)

    def _send_error(self, conn, status: int, method: str) -> None:
        phrase = HTTPStatus(status).phrase
        body = ("%d %s\n" % (status, phrase)).encode()
        headers = [("Content-Type", "text/plain; charset=utf-8"),
                   ("Cache-Control", "no-store"),
                   ("X-Content-Type-Options", "nosniff"),
                   ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"),
                   ("Referrer-Policy", "no-referrer"),
                   ("X-Frame-Options", "DENY")]
        if status == 429:
            headers.append(("Retry-After", "5"))
        self._write(conn, "%d %s" % (status, phrase), headers, body, method)

    def _write(self, conn, status: str, headers, body: bytes, method: str) -> None:
        lines = ["HTTP/1.1 " + status]
        lines += ["%s: %s" % (k, v) for k, v in headers]
        lines.append("Content-Length: %d" % len(body))
        lines.append("Connection: close")
        payload = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
        if method != "HEAD":
            payload += body
        conn.settimeout(self.limits.write_timeout)
        try:
            conn.sendall(payload)
        except OSError:
            pass


def _bad_header(text) -> bool:
    return any(ch in str(text) for ch in "\r\n\0")


def _close(conn: socket.socket) -> None:
    try:
        conn.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    conn.close()


def run(app, host: str, port: int, limits: Limits, proxy_protocol: bool,
        unix_path: str | None = None, socket_group: str | None = None) -> None:
    server = Server(app, host, port, limits, proxy_protocol, unix_path, socket_group)
    server.bind()

    def _stop(signum, frame):
        server.shutdown()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    sys.stderr.write("listening on %s\n" % (unix_path or "%s:%d" % (host, server.port)))
    sys.stderr.flush()
    server.serve_forever()
