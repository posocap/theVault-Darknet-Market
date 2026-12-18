"""Unit tests for the web app (stdlib unittest; run: python3 -m unittest discover tests/unit)."""

import base64
import io
import os
import random
import socket
import sys
import tempfile
import threading
import time
import shutil
import subprocess
import unittest
import urllib.parse
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "app"))

from onionlab_app import server, web  # noqa: E402
from onionlab_app.auth import sqlite as auth_sqlite  # noqa: E402
from onionlab_app.captcha import simple  # noqa: E402
from onionlab_app.config import build  # noqa: E402


def write(path, text):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


# ======================================================================= server

class ParseHeadTests(unittest.TestCase):
    L = server.Limits()

    def parse(self, raw):
        return server.parse_head(raw.encode("latin-1"), self.L)

    def status(self, raw):
        with self.assertRaises(server.HttpError) as cm:
            self.parse(raw)
        return cm.exception.status

    def test_valid(self):
        method, target, version, headers = self.parse("GET /a?b=1 HTTP/1.1\r\nHost: x\r\nX-A: 1")
        self.assertEqual((method, target, version, headers["host"]), ("GET", "/a?b=1", "HTTP/1.1", "x"))

    def test_rejections(self):
        self.assertEqual(self.status("GET / HTTP/1.1"), 400)                       # no Host
        self.assertEqual(self.status("PUT / HTTP/1.1\r\nHost: x"), 501)
        self.assertEqual(self.status("GET / HTTP/2.0\r\nHost: x"), 505)
        self.assertEqual(self.status("GET http://evil/ HTTP/1.1\r\nHost: x"), 400)  # absolute-form
        self.assertEqual(self.status("GET //x HTTP/1.1\r\nHost: x"), 400)
        self.assertEqual(self.status("GET /a b HTTP/1.1\r\nHost: x"), 400)
        self.assertEqual(self.status("GET / HTTP/1.1\r\nHost: x\r\n folded"), 400)   # obs-fold
        self.assertEqual(self.status("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nContent-Length: 2"), 400)
        self.assertEqual(self.status("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked"), 501)
        self.assertEqual(self.status("GET /%s HTTP/1.1\r\nHost: x" % ("a" * 5000)), 414)
        self.assertEqual(self.status("GET / HTTP/1.1\r\nHost: x\r\n" + "\r\n".join("H%d: v" % i for i in range(100))), 431)
        self.assertEqual(self.status("GET / HTTP/1.1\r\nHost: x\r\nBad Name: v"), 400)


class ProxyProtocolTests(unittest.TestCase):
    def test_tor_circuit_id(self):
        self.assertEqual(server.parse_proxy_v1(b"PROXY TCP6 fc00:dead:beef:4dad::0:2a ::1 65535 42"), 42)
        self.assertEqual(server.parse_proxy_v1(b"PROXY TCP6 fc00:dead:beef:4dad::1:0 ::1 65535 42"), 65536)

    def test_unknown_and_bad(self):
        self.assertIsNone(server.parse_proxy_v1(b"PROXY UNKNOWN"))
        for bad in (b"PROXY TCP6 nope ::1 1 2", b"PROXY TCP9 ::1 ::1 1 2", b"PROXY TCP6 ::1 ::1 1 99999"):
            with self.assertRaises(ValueError):
                server.parse_proxy_v1(bad)


class RateLimiterTests(unittest.TestCase):
    def test_burst_then_refill(self):
        rl = server.RateLimiter(rate=50, burst=3)
        self.assertEqual([rl.allow("c") for _ in range(4)], [True, True, True, False])
        self.assertTrue(rl.allow("other"))
        time.sleep(0.05)
        self.assertTrue(rl.allow("c"))

    def test_bounded(self):
        rl = server.RateLimiter(rate=1, burst=1, max_keys=10)
        for i in range(100):
            rl.allow(i)
        self.assertLessEqual(len(rl._buckets), 10)


def echo_app(environ, start_response):
    body = ("%s %s %s %s" % (environ["REQUEST_METHOD"], environ["PATH_INFO"],
                             environ.get("onionlab.circuit_id"),
                             environ["wsgi.input"].read().decode())).encode()
    start_response("200 OK", [("Content-Type", "text/plain"), ("Server", "leaky/1.0"),
                              ("Date", "Mon, 01 Jan 2024 00:00:00 GMT")])
    return [body]


class LiveServerTests(unittest.TestCase):
    def setUp(self):
        limits = server.Limits(head_timeout=0.5, body_timeout=0.5, max_connections=4,
                               rate_per_second=1000, rate_burst=1000, max_body_bytes=100)
        self.srv = server.Server(echo_app, "127.0.0.1", 0, limits, proxy_protocol=True)
        self.srv.bind()
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.srv.shutdown()
        self.thread.join(2)

    def raw(self, data: bytes, timeout=3.0) -> bytes:
        with socket.create_connection(("127.0.0.1", self.srv.port), timeout=timeout) as s:
            s.sendall(data)
            chunks = []
            while True:
                try:
                    chunk = s.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                chunks.append(chunk)
            return b"".join(chunks)

    def test_get_with_proxy_and_no_fingerprint_headers(self):
        resp = self.raw(b"PROXY TCP6 fc00:dead:beef:4dad::0:7 ::1 65535 42\r\n"
                        b"GET /hi HTTP/1.1\r\nHost: x\r\n\r\n")
        head, _, body = resp.partition(b"\r\n\r\n")
        self.assertTrue(head.startswith(b"HTTP/1.1 200"))
        self.assertEqual(body, b"GET /hi 7 ")
        self.assertNotIn(b"Server:", head)
        self.assertNotIn(b"Date:", head)
        self.assertIn(b"Connection: close", head)

    def test_local_client_without_proxy_header(self):
        resp = self.raw(b"GET / HTTP/1.0\r\n\r\n")
        self.assertIn(b"GET / None", resp)

    def test_head_has_no_body(self):
        resp = self.raw(b"HEAD /x HTTP/1.1\r\nHost: x\r\n\r\n")
        self.assertTrue(resp.endswith(b"\r\n\r\n"))
        self.assertIn(b"Content-Length: 13", resp)  # len("HEAD /x None ")

    def test_post(self):
        resp = self.raw(b"POST /f HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc")
        self.assertTrue(resp.endswith(b"POST /f None abc"))
        self.assertIn(b" 411 ", self.raw(b"POST /f HTTP/1.1\r\nHost: x\r\n\r\n"))
        self.assertIn(b" 413 ", self.raw(b"POST /f HTTP/1.1\r\nHost: x\r\nContent-Length: 500\r\n\r\n"))

    def test_slowloris_is_cut_off(self):
        start = time.monotonic()
        with socket.create_connection(("127.0.0.1", self.srv.port), timeout=5) as s:
            s.sendall(b"GET / HTTP/1.1\r\n")
            for _ in range(10):
                time.sleep(0.1)
                try:
                    s.sendall(b"X")
                except OSError:
                    break
            data = s.recv(100)
        self.assertEqual(data, b"")              # closed silently
        self.assertLess(time.monotonic() - start, 2.5)

    def test_connection_cap_sheds_load(self):
        held = [socket.create_connection(("127.0.0.1", self.srv.port)) for _ in range(4)]
        time.sleep(0.1)
        try:
            extra = socket.create_connection(("127.0.0.1", self.srv.port), timeout=2)
            extra.sendall(b"GET / HTTP/1.0\r\n\r\n")
            self.assertEqual(extra.recv(100), b"")
            extra.close()
        finally:
            for s in held:
                s.close()

    def test_bad_proxy_line_closed(self):
        self.assertEqual(self.raw(b"PROXY garbage here\r\nGET / HTTP/1.0\r\n\r\n"), b"")

    def test_rate_limit_per_circuit(self):
        self.srv.rate_limiter = server.RateLimiter(rate=0.001, burst=2)
        req = b"PROXY TCP6 fc00:dead:beef:4dad::0:9 ::1 65535 42\r\nGET / HTTP/1.0\r\n\r\n"
        codes = [self.raw(req)[9:12] for _ in range(3)]
        self.assertEqual(codes, [b"200", b"200", b"429"])
        other = b"PROXY TCP6 fc00:dead:beef:4dad::0:a ::1 65535 42\r\nGET / HTTP/1.0\r\n\r\n"
        self.assertEqual(self.raw(other)[9:12], b"200")


# ======================================================================= web

class WebTests(unittest.TestCase):
    def test_static_files_refuse_escape(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "pub", "sub"))
            write(os.path.join(d, "secret.txt"), "s")
            write(os.path.join(d, "pub", "a.css"), "a")
            write(os.path.join(d, "pub", ".hidden"), "h")
            write(os.path.join(d, "pub", "sub", "index.html"), "i")
            os.symlink(os.path.join(d, "secret.txt"), os.path.join(d, "pub", "link.txt"))
            files = web.StaticFiles(os.path.join(d, "pub"))
            self.assertIsNotNone(files.response("a.css"))
            self.assertEqual(files.response("sub/").body, b"i")
            for bad in ("../secret.txt", "sub/../../secret.txt", ".hidden", "link.txt", "a.css\x00"):
                self.assertIsNone(files.response(bad), bad)

    def test_templates_escape(self):
        with tempfile.TemporaryDirectory() as d:
            write(os.path.join(d, "t.html"), "<p>$x</p>$y")
            t = web.Templates([d])
            self.assertEqual(t.render("t.html", x="<script>", y=web.Markup("<b>")),
                             "<p>&lt;script&gt;</p><b>")

    def test_csrf(self):
        csrf = web.Csrf(b"k" * 32)
        req = web.Request({"HTTP_COOKIE": ""})
        cookies = []
        token = csrf.token(req, cookies)
        name, value = cookies[0]
        good = web.Request({"REQUEST_METHOD": "POST", "HTTP_COOKIE": "%s=%s" % (name, value),
                            "CONTENT_TYPE": "application/x-www-form-urlencoded",
                            "CONTENT_LENGTH": str(len("csrf_token=" + token)),
                            "wsgi.input": io.BytesIO(("csrf_token=" + token).encode())})
        self.assertTrue(csrf.valid(good))
        bad = web.Request({"REQUEST_METHOD": "POST", "HTTP_COOKIE": "%s=%s" % (name, value),
                           "CONTENT_TYPE": "application/x-www-form-urlencoded",
                           "CONTENT_LENGTH": "12", "wsgi.input": io.BytesIO(b"csrf_token=x")})
        self.assertFalse(csrf.valid(bad))

    def test_form_field_limit(self):
        body = "&".join("f%d=1" % i for i in range(1000)).encode()
        req = web.Request({"REQUEST_METHOD": "POST", "CONTENT_TYPE": "application/x-www-form-urlencoded",
                           "CONTENT_LENGTH": str(len(body)), "wsgi.input": io.BytesIO(body)})
        self.assertEqual(req.form, {})


# ======================================================================= captcha

class CaptchaTests(unittest.TestCase):
    def setUp(self):
        self.c = simple.SimpleImageCaptcha({"ttl_seconds": "60"}, "/nonexistent")

    def _issue(self):
        html = self.c.challenge()
        cid = html.split('name="%s" value="' % self.c.id_field)[1].split('"')[0]
        return cid, self.c._pending[cid][0]

    def test_single_use(self):
        cid, answer = self._issue()
        self.assertTrue(self.c.verify({self.c.id_field: cid, self.c.answer_field: answer.lower()}))
        self.assertFalse(self.c.verify({self.c.id_field: cid, self.c.answer_field: answer}))

    def test_wrong_answer_burns_challenge(self):
        cid, answer = self._issue()
        self.assertFalse(self.c.verify({self.c.id_field: cid, self.c.answer_field: "XXXXX"}))
        self.assertFalse(self.c.verify({self.c.id_field: cid, self.c.answer_field: answer}))

    def test_expiry_and_bound(self):
        cid, answer = self._issue()
        a, seed, _exp = self.c._pending[cid]
        self.c._pending[cid] = (a, seed, time.monotonic() - 1)   # expired
        self.assertFalse(self.c.verify({self.c.id_field: cid, self.c.answer_field: answer}))
        self.c.max_pending = 50
        for _ in range(200):
            self.c.challenge()
        self.assertLessEqual(len(self.c._pending), 50)

    def test_png_is_valid_and_stable(self):
        png = simple.render_png("ACK79", random.Random(5))
        self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertEqual(png, simple.render_png("ACK79", random.Random(5)))
        idat = png[png.index(b"IDAT") + 4:png.index(b"IEND") - 8]
        self.assertEqual(len(zlib.decompress(idat)), (simple.WIDTH + 1) * simple.HEIGHT)


# ======================================================================= auth

class AuthTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.a = auth_sqlite.SQLiteAuth({}, self.dir.name)

    def tearDown(self):
        self.dir.cleanup()

    def test_register_and_login(self):
        self.assertIsNone(self.a.register("Alice_1", "correct horse battery"))
        self.assertEqual(self.a.register("alice_1", "another password!"), "That username is taken.")
        user = self.a.authenticate("ALICE_1", "correct horse battery")
        self.assertEqual(user.username, "alice_1")
        self.assertIsNone(self.a.authenticate("alice_1", "wrong password"))
        self.assertIsNone(self.a.authenticate("nobody", "whatever"))

    def test_validation(self):
        self.assertIsNotNone(self.a.register("ab", "longenoughpw"))
        self.assertIsNotNone(self.a.register("bad name", "longenoughpw"))
        self.assertIsNotNone(self.a.register("bob", "short"))
        self.assertIsNotNone(self.a.register("bobbybob", "BobbyBob  "[:8] + "  "))

    def test_sessions(self):
        self.a.register("carol", "a very good password")
        user = self.a.authenticate("carol", "a very good password")
        token = self.a.create_session(user)
        self.assertEqual(self.a.session_user(token), user)
        self.assertIsNone(self.a.session_user(token + "x"))
        self.a.end_session(token)
        self.assertIsNone(self.a.session_user(token))
        token = self.a.create_session(user)
        self.a.idle_timeout = -1
        self.assertIsNone(self.a.session_user(token))

    def test_tokens_hashed_at_rest(self):
        self.a.register("dave", "a very good password")
        token = self.a.create_session(self.a.authenticate("dave", "a very good password"))
        with open(self.a.path, "rb") as fh:
            self.assertNotIn(token.encode(), fh.read())

    def test_hostile_hash_parameters_rejected(self):
        salt = base64.b64encode(b"s" * 16).decode()
        self.assertFalse(auth_sqlite.verify_password("x", "scrypt$30$8$1$%s$%s" % (salt, salt)))
        self.assertFalse(auth_sqlite.verify_password("x", "garbage"))


# ======================================================================= demo site flow

class DemoClient(unittest.TestCase):
    """Drives the demo app in-process (helpers only, no tests)."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.app, _cfg = build(None, os.path.join(self.dir.name, "site"), self.dir.name)
        self.cookies = {}

    def tearDown(self):
        self.dir.cleanup()

    def call(self, method, path, form=None):
        body = urllib.parse.urlencode(form or {}).encode()
        environ = {"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": "",
                   "HTTP_COOKIE": "; ".join("%s=%s" % kv for kv in self.cookies.items()),
                   "CONTENT_TYPE": "application/x-www-form-urlencoded",
                   "CONTENT_LENGTH": str(len(body)), "wsgi.input": io.BytesIO(body)}
        captured = {}

        def start_response(status, headers):
            captured["status"], captured["headers"] = int(status[:3]), headers

        out = b"".join(self.app(environ, start_response)).decode()
        for k, v in captured["headers"]:
            if k == "Set-Cookie":
                name, value = v.split(";")[0].split("=", 1)
                if "Max-Age=0" in v:
                    self.cookies.pop(name, None)
                else:
                    self.cookies[name] = value
        return captured["status"], dict(captured["headers"]), out

    def form_fields(self, page):
        token = page.split('name="csrf_token" value="')[1].split('"')[0]
        c = self.app_captcha()
        cid = page.split('name="%s" value="' % c.id_field)[1].split('"')[0]
        fields = {"csrf_token": token, c.id_field: cid}
        if hasattr(c, "answer_field"):                       # typed characters
            fields[c.answer_field] = c._pending[cid][0]
        else:                                                # click the open shape
            cx, cy, _r = c._pending[cid][1]
            fields[c.click_field + ".x"], fields[c.click_field + ".y"] = str(cx), str(cy)
        return fields

    def wrong_answer(self, fields):
        c = self.app_captcha()
        if hasattr(c, "answer_field"):
            fields[c.answer_field] = "WRONG"
        else:
            fields[c.click_field + ".x"] = "-1"

    def app_captcha(self):
        # The demo's captcha instance is reachable through the router's routes.
        for _prefix, _m, handler in self.app.router._prefix:
            owner = getattr(handler, "__self__", None)
            if owner is not None and hasattr(owner, "id_field"):
                return owner
        raise AssertionError("captcha route missing")


class DemoFlowTests(DemoClient):
    def test_full_flow(self):
        status, headers, page = self.call("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("Hello, world.", page)
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])

        _s, _h, page = self.call("GET", "/register")
        fields = self.form_fields(page)
        fields.update(username="erin", password="a strong passphrase", password_confirm="a strong passphrase")
        status, headers, _ = self.call("POST", "/register", fields)
        self.assertEqual((status, headers.get("Location")), (303, "/account"))
        status, _h, page = self.call("GET", "/account")
        self.assertEqual(status, 200)
        self.assertIn("Hello, erin.", page)

        token = page.split('name="csrf_token" value="')[1].split('"')[0]
        self.call("POST", "/logout", {"csrf_token": token})
        status, headers, _ = self.call("GET", "/account")
        self.assertEqual((status, headers.get("Location")), (303, "/login"))

        _s, _h, page = self.call("GET", "/login")
        fields = self.form_fields(page)
        fields.update(username="erin", password="wrong password!!")
        status, _h, page = self.call("POST", "/login", fields)
        self.assertEqual(status, 400)
        self.assertIn("Invalid username or password.", page)

    def test_csrf_and_captcha_enforced(self):
        _s, _h, page = self.call("GET", "/register")
        fields = self.form_fields(page)
        fields.update(username="frank", password="a strong passphrase", password_confirm="a strong passphrase")
        bad = dict(fields, csrf_token="nope")
        self.assertEqual(self.call("POST", "/register", bad)[0], 400)
        _s, _h, page = self.call("GET", "/register")
        fields = self.form_fields(page)
        fields.update(username="frank", password="a strong passphrase",
                      password_confirm="a strong passphrase")
        self.wrong_answer(fields)
        status, _h, page = self.call("POST", "/register", fields)
        self.assertEqual(status, 400)
        self.assertIn('class="error"', page)

    def test_404_and_405(self):
        self.assertEqual(self.call("GET", "/nope")[0], 404)
        self.assertEqual(self.call("POST", "/")[0], 405)




class SignInModeTests(DemoClient):
    """[auth] login = password | key | both | either, usernames = custom |
    suggested | assigned, with real ssh-keygen / gpg signatures."""

    LOGIN, NAMES = "key", "custom"

    def setUp(self):
        if not shutil.which("ssh-keygen"):
            self.skipTest("ssh-keygen not installed")
        self.dir = tempfile.TemporaryDirectory()
        cfg = os.path.join(self.dir.name, "onionlab.ini")
        write(cfg, "[auth]\nbackend = sqlite\nlogin = %s\nusernames = %s\n"
              % (self.LOGIN, self.NAMES))
        self.app, _cfg = build(cfg, os.path.join(self.dir.name, "site"), self.dir.name)
        self.cookies = {}
        self.key = os.path.join(self.dir.name, "id")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", self.key],
                       check=True)
        with open(self.key + ".pub") as fh:
            self.pub = fh.read().strip()

    def sign(self, page, key=None):
        text = web.html.unescape(page.split('<pre class="challenge">')[1].split("</pre>")[0])
        ns = page.split("-n ")[1].split(" ")[0]
        path = os.path.join(self.dir.name, "challenge.txt")
        write(path, text)
        if os.path.exists(path + ".sig"):
            os.unlink(path + ".sig")
        subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", key or self.key, "-n", ns, path],
                       check=True, capture_output=True)
        with open(path + ".sig") as fh:
            return fh.read()

    def confirm(self, page, action, signature):
        token = page.split('name="csrf_token" value="')[1].split('"')[0]
        cid = page.split('name="challenge_id" value="')[1].split('"')[0]
        return self.call("POST", action, {"csrf_token": token, "challenge_id": cid,
                                          "signature": signature})

    def register(self, username="gina", password="", public_key=None):
        _s, _h, page = self.call("GET", "/register")
        fields = self.form_fields(page)
        if 'name="assigned"' in page:
            fields["assigned"] = web.html.unescape(
                page.split('name="assigned" value="')[1].split('"')[0])
        else:
            fields["username"] = username
        if password:
            fields.update(password=password, password_confirm=password)
        fields["public_key"] = self.pub if public_key is None else public_key
        return self.call("POST", "/register", fields), page

    def login(self, username="gina", password=""):
        _s, _h, page = self.call("GET", "/login")
        fields = self.form_fields(page)
        fields.update(username=username, password=password)
        return self.call("POST", "/login", fields)

    def logout(self):
        _s, _h, page = self.call("GET", "/")
        token = page.split('name="csrf_token" value="')[1].split('"')[0]
        self.call("POST", "/logout", {"csrf_token": token})

    def test_key_register_and_login(self):
        (status, _h, page), _form = self.register()
        self.assertEqual(status, 200)
        self.assertIn("ssh-keygen -Y sign", page)
        self.assertIn("site: this site (id ", page)        # names this installation
        status, headers, _ = self.confirm(page, "/register/confirm", "garbage")
        self.assertEqual(status, 400)
        status, headers, _ = self.confirm(page, "/register/confirm", self.sign(page))
        self.assertEqual((status, headers.get("Location")), (303, "/account"))
        self.assertIn("SHA256:", self.call("GET", "/account")[2])
        self.logout()
        status, _h, page = self.login()
        self.assertEqual(status, 200)
        signature = self.sign(page)
        status, headers, _ = self.confirm(page, "/login/confirm", signature)
        self.assertEqual((status, headers.get("Location")), (303, "/account"))
        self.logout()
        # A challenge is single-use: replaying the same signature fails.
        self.assertEqual(self.confirm(page, "/login/confirm", signature)[0], 400)
        # Another key cannot sign in, and unknown names get a challenge too.
        other = os.path.join(self.dir.name, "other")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", other], check=True)
        status, _h, page = self.login()
        self.assertEqual(self.confirm(page, "/login/confirm", self.sign(page, other))[0], 400)
        status, _h, page = self.login("nobody")
        self.assertEqual(status, 200)
        self.assertEqual(self.confirm(page, "/login/confirm", self.sign(page))[0], 400)

    def test_key_mode_needs_valid_key(self):
        (status, _h, page), _form = self.register("x")          # checked before signing
        self.assertEqual(status, 400)
        self.assertIn("Username:", page)
        (status, _h, page), _form = self.register(public_key="not a key")
        self.assertEqual(status, 400)
        (status, _h, page), _form = self.register(
            public_key="-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n")
        self.assertIn("PRIVATE", page)


class BothModeTests(SignInModeTests):
    LOGIN = "both"

    def test_key_register_and_login(self):
        (status, _h, page), _form = self.register(password="a strong passphrase")
        status, headers, _ = self.confirm(page, "/register/confirm", self.sign(page))
        self.assertEqual(status, 303)
        self.logout()
        self.assertEqual(self.login(password="wrong password!!")[0], 400)
        status, _h, page = self.login(password="a strong passphrase")
        self.assertIn('class="challenge"', page)
        status, headers, _ = self.confirm(page, "/login/confirm", self.sign(page))
        self.assertEqual((status, headers.get("Location")), (303, "/account"))


class EitherModeTests(SignInModeTests):
    LOGIN, NAMES = "either", "suggested"

    def test_key_register_and_login(self):
        _s, _h, page = self.call("GET", "/register")
        suggested = page.split('id="username" name="username" value="')[1].split('"')[0]
        self.assertRegex(suggested, r"^[a-z]+[0-9]{4}$")
        # Password-only account.
        (status, headers, _), _f = self.register("pw_user", "a strong passphrase", "")
        self.assertEqual(status, 303)
        self.logout()
        self.assertEqual(self.login("pw_user", "a strong passphrase")[0], 303)
        self.logout()
        # Key-only account: the password field stays empty at sign-in.
        (status, _h, page), _f = self.register("key_user", "", None)
        self.assertEqual(self.confirm(page, "/register/confirm", self.sign(page))[0], 303)
        self.logout()
        status, _h, page = self.login("key_user", "")
        self.assertEqual(self.confirm(page, "/login/confirm", self.sign(page))[0], 303)
        self.logout()
        # Neither: refused.
        (status, _h, page), _f = self.register("empty_user", "", "")
        self.assertEqual(status, 400)
        # The key-only account has no password to guess.
        self.assertEqual(self.login("key_user", "anything at all")[0], 400)


class AssignedNameTests(SignInModeTests):
    LOGIN, NAMES = "password", "assigned"

    def test_key_register_and_login(self):
        (status, headers, _), page = self.register(password="a strong passphrase", public_key="")
        self.assertEqual(status, 303)
        name = page.split('<p class="assigned"><strong>')[1].split("<")[0]
        self.assertRegex(name, r"^[a-z]+[0-9]{4}$")
        self.assertIn("Hello, %s." % name, self.call("GET", "/account")[2])
        # A forged or edited assignment is refused.
        _s, _h, page = self.call("GET", "/register")
        fields = self.form_fields(page)
        fields.update(assigned="mallory|9999999999|00", username="mallory",
                      password="a strong passphrase", password_confirm="a strong passphrase")
        self.assertEqual(self.call("POST", "/register", fields)[0], 400)

    def test_key_mode_needs_valid_key(self):
        pass


class KeyVerifierTests(unittest.TestCase):
    """OpenPGP keys and signatures made by GnuPG itself."""

    def setUp(self):
        if not shutil.which("gpg"):
            self.skipTest("gpg not installed")
        self.dir = tempfile.TemporaryDirectory()
        self.env = dict(os.environ, GNUPGHOME=os.path.join(self.dir.name, "g"))
        os.mkdir(self.env["GNUPGHOME"], 0o700)

    def tearDown(self):
        subprocess.run(["gpgconf", "--kill", "all"], env=self.env, capture_output=True)
        self.dir.cleanup()

    def gpg(self, *args, data=None):
        return subprocess.run(["gpg", "--batch", "--quiet", "--yes", "--passphrase", "",
                               "--pinentry-mode", "loopback"] + list(args), env=self.env,
                              input=data, capture_output=True, check=True).stdout

    def test_default_and_rsa_keys(self):
        from onionlab_app.auth import keys
        msg = "Example sign-in\nuser: alice\ncode: xyz\n"
        # GnuPG's default: Ed25519 primary + Curve25519 encryption subkey.
        self.gpg("--quick-gen-key", "a <a@x>", "default", "default", "never")
        self.gpg("--quick-gen-key", "r <r@x>", "rsa3072", "sign", "never")
        for uid in ("a@x", "r@x"):
            key = keys.parse_public_key(self.gpg("--armor", "--export", uid).decode())
            clear = self.gpg("-u", uid, "--clearsign", data=msg.encode()).decode()
            detached = self.gpg("-u", uid, "--armor", "--detach-sign", data=msg.encode()).decode()
            self.assertTrue(keys.verify(key, clear, msg, ""))
            self.assertTrue(keys.verify(key, detached, msg, ""))
            self.assertFalse(keys.verify(key, clear, msg.replace("alice", "bob"), ""))
            self.assertFalse(keys.verify(key, clear.replace("alice", "bob"), msg, ""))
        a = keys.parse_public_key(self.gpg("--armor", "--export", "a@x").decode())
        r_sig = self.gpg("-u", "r@x", "--clearsign", data=msg.encode()).decode()
        self.assertFalse(keys.verify(a, r_sig, msg, ""))
        fpr = self.gpg("--with-colons", "--fingerprint", "a@x").decode()
        primary = [l for l in fpr.splitlines() if l.startswith("fpr:")][0].split(":")[9]
        self.assertEqual(a.fingerprint.replace(" ", ""), primary)
        with self.assertRaises(keys.KeyError_):
            keys.parse_public_key(self.gpg("--armor", "--export-secret-keys", "a@x").decode())
        # A private key appended to the public one: refused, never stored.
        public = self.gpg("--armor", "--export", "a@x").decode()
        secret = self.gpg("--armor", "--export-secret-keys", "a@x").decode()
        with self.assertRaises(keys.KeyError_):
            keys.parse_public_key(public + "\n" + secret)
        # Stored form: only the key packets, re-armored; it parses to the same key.
        stored = keys.parse_public_key(public).text
        self.assertNotIn("a@x", stored)
        again = keys.parse_public_key(stored)
        self.assertEqual(again.fingerprint, a.fingerprint)
        self.assertTrue(keys.verify(again, self.gpg("-u", "a@x", "--clearsign",
                                                    data=msg.encode()).decode(), msg, ""))

    def test_rfc8032_vector(self):
        from onionlab_app.auth import keys
        pk = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertTrue(keys.ed25519_verify(pk, b"", sig))
        self.assertFalse(keys.ed25519_verify(pk, b"x", sig))
        # Small-order public key (the identity point): would verify anything.
        identity = (1).to_bytes(32, "little")
        self.assertFalse(keys.ed25519_verify(identity, b"any", identity + bytes(32)))


class CaptchaVarietyTests(unittest.TestCase):
    """No two installations share markup or look; the closed task works."""

    def test_installations_differ(self):
        from onionlab_app.captcha import circle
        seen_markup, seen_look = set(), set()
        for _ in range(12):
            with tempfile.TemporaryDirectory() as d:
                c = circle.OpenCircleCaptcha({}, d)
                html = str(c.challenge())
                skeleton = __import__("re").sub(r'"[^"]*"|>[^<]*<', "", html)
                seen_markup.add((skeleton, c.style.image_suffix))
                st = c.style
                seen_look.add((tuple(st.shapes), st.task, st.width, st.stroke, st.shape_size,
                               st.png_filter))
        self.assertGreater(len(seen_markup), 3)
        self.assertGreater(len(seen_look), 10)

    def test_closed_task_target_is_whole(self):
        from onionlab_app.captcha import circle
        with tempfile.TemporaryDirectory() as d:
            c = circle.OpenCircleCaptcha({"task": "closed", "shapes": "star,ellipse,octagon",
                                          "shape_colors": "#204060,#602040",
                                          "background_colors": "#f0f0e0,#e0e8f0",
                                          "background": "gradient", "stroke": "3",
                                          "shape_size": "14-18", "count": "6-8",
                                          "gap": "large"}, d)
            self.assertEqual(c.style.task, "closed")
            self.assertNotIn("gap)", c.style.prompt)
            png, target = circle.render(random.Random(3), c.style)
            self.assertEqual(target, circle.layout(random.Random(3), c.style)[0][:3])
            self.assertEqual(circle.png_decode(png)[:2], (c.style.width, c.style.height))


class NoIdentifyingStringsTests(DemoFlowTests):
    """Nothing a visitor receives may name the software."""

    def test_pages_headers_and_errors_are_anonymous(self):
        for method, path in (("GET", "/"), ("GET", "/login"), ("GET", "/register"),
                             ("GET", "/no-such-page"), ("GET", "/static/style.css"),
                             ("POST", "/login"), ("HEAD", "/")):
            status, headers, body = self.call(method, path)
            blob = (body + " ".join("%s: %s" % kv for kv in headers.items())).lower()
            for word in ("onionlab", "python", "wsgi", "server:"):
                self.assertNotIn(word, blob, "%s %s exposes %r" % (method, path, word))




class OpenCircleCaptchaTests(unittest.TestCase):
    def setUp(self):
        from onionlab_app.captcha.circle import OpenCircleCaptcha
        self.dir = tempfile.TemporaryDirectory()
        self.c = OpenCircleCaptcha({}, self.dir.name)

    def tearDown(self):
        self.dir.cleanup()

    def _issue(self):
        html = str(self.c.challenge())
        cid = html.split('name="%s" value="' % self.c.id_field)[1].split('"')[0]
        return cid, self.c._pending[cid][1]

    def _form(self, cid, x, y):
        return {self.c.id_field: cid, self.c.click_field + ".x": str(x),
                self.c.click_field + ".y": str(y)}

    def test_click_on_open_shape_passes_once(self):
        cid, (cx, cy, r) = self._issue()
        form = self._form(cid, cx + r, cy)
        self.assertTrue(self.c.verify(dict(form)))
        self.assertFalse(self.c.verify(dict(form)))          # single use

    def test_misses_and_garbage_fail(self):
        import random
        from onionlab_app.captcha import circle
        for click in (("abc", "1"), ("", ""), ("-5", "10"), ("99999", "1")):
            cid, _t = self._issue()
            self.assertFalse(self.c.verify(self._form(cid, *click)))
        cid, _t = self._issue()
        other = circle.layout(random.Random(self.c._pending[cid][0]), self.c.style)[1]
        self.assertFalse(self.c.verify(self._form(cid, other[0], other[1])))

    def test_picture_is_stable_and_matches_answer(self):
        import random
        from onionlab_app.captcha import circle
        png1, t1 = circle.render(random.Random(7), self.c.style)
        png2, _t2 = circle.render(random.Random(7), self.c.style)
        self.assertEqual(png1, png2)
        self.assertTrue(png1.startswith(b"\x89PNG"))
        self.assertEqual(t1, circle.layout(random.Random(7), self.c.style)[0][:3])

    def test_each_install_looks_different_and_names_are_stable(self):
        from onionlab_app.captcha.circle import OpenCircleCaptcha
        again = OpenCircleCaptcha({}, self.dir.name)             # same install
        self.assertEqual((again.route, again.id_field, again.style.width),
                         (self.c.route, self.c.id_field, self.c.style.width))
        looks = set()
        for _ in range(6):
            with tempfile.TemporaryDirectory() as other:
                o = OpenCircleCaptcha({}, other)
                looks.add((o.route, o.id_field, o.click_field, tuple(o.style.shapes),
                           o.style.colors, o.style.background, o.style.width))
        self.assertEqual(len(looks), 6)
        self.assertNotIn("captcha", self.c.route + self.c.id_field + self.c.click_field)

    def test_explicit_options_and_background_image(self):
        import random
        from onionlab_app.captcha import circle
        bg = bytearray()
        for y in range(10):
            bg += bytes([100, 150, 200]) * 10
        path = os.path.join(self.dir.name, "bg.png")
        with open(path, "wb") as fh:
            fh.write(circle.png_encode(10, 10, bg))
        c = circle.OpenCircleCaptcha({"shapes": "square,triangle", "colors": "gray",
                                      "background": "image", "background_image": path,
                                      "background_opacity": "0.5", "size": "300x200",
                                      "clutter": "low", "prompt": "Click it"}, self.dir.name)
        self.assertEqual((c.style.width, c.style.height), (300, 200))
        kinds = {s[3] for s in circle.layout(random.Random(1), c.style)}
        self.assertTrue(kinds <= {"square", "triangle"})
        png, _t = circle.render(random.Random(1), c.style)
        w, h, _px = circle.png_decode(png)
        self.assertEqual((w, h), (300, 200))
        self.assertIn("Click it", str(c.challenge()))
        from onionlab_app.config import ConfigError
        for bad in ({"shapes": "blob"}, {"colors": "neon"}, {"task": "x"}, {"stroke": "0-9"},
                    {"shape_colors": "red"}, {"gap": "huge"},
                    {"count": "30", "shape_size": "40", "size": "200x140"}, {"size": "10x10"},
                    {"background_opacity": "2"}, {"background": "image"}):
            with self.assertRaises(ConfigError):
                circle.OpenCircleCaptcha(bad, self.dir.name)




class Round2HttpTests(unittest.TestCase):
    def test_header_ambiguity_and_empty_host_refused(self):
        from onionlab_app.server import HttpError, Limits, parse_head
        lim = Limits()
        for head in (b"GET / HTTP/1.1\r\nHost: x\r\nX_Forwarded: 1",
                     b"GET / HTTP/1.1\r\nHost: "):
            with self.assertRaises(HttpError):
                parse_head(head, lim)
        self.assertEqual(parse_head(b"GET / HTTP/1.1\r\nHost: x\r\nX-A: 1", lim)[3]["x-a"], "1")

    def test_head_limit_holds_when_delimiter_arrives_late(self):
        from onionlab_app.server import HttpError, Server

        class Conn:
            def settimeout(self, t):
                pass

            def recv(self, n):
                return b""
        srv = Server.__new__(Server)
        buf = bytearray(b"A" * 100 + b"\r\n\r\n")
        with self.assertRaises(HttpError):
            srv._recv_until(Conn(), buf, b"\r\n\r\n", time.monotonic() + 5, 50)

    def test_content_length_only_ascii_digits(self):
        from onionlab_app.server import HttpError, Limits, Server
        srv = Server.__new__(Server)
        srv.limits = Limits()
        for raw in ("²", "1e3", "-1", " 5"):
            with self.assertRaises(HttpError):
                srv._read_body(None, "POST", {"content-length": raw}, b"")

    def test_per_circuit_concurrency(self):
        from onionlab_app.server import Limits, Server
        srv = Server(lambda e, s: [], limits=Limits(max_per_circuit=2))
        key = ("circuit", 7)
        self.assertTrue(srv._enter(key))
        self.assertTrue(srv._enter(key))
        self.assertFalse(srv._enter(key))
        self.assertTrue(srv._enter(("circuit", 8)))
        srv._leave(key)
        self.assertTrue(srv._enter(key))

    def test_static_index_symlink_and_special_files(self):
        from onionlab_app.web import StaticFiles
        with tempfile.TemporaryDirectory() as tmp:
            root, outside = os.path.join(tmp, "root"), os.path.join(tmp, "secret.txt")
            os.makedirs(os.path.join(root, "sub"))
            with open(outside, "w") as fh:
                fh.write("secret")
            os.symlink(outside, os.path.join(root, "sub", "index.html"))
            os.mkfifo(os.path.join(root, "pipe.html"))
            with open(os.path.join(root, "ok.html"), "w") as fh:
                fh.write("ok")
            files = StaticFiles(root)
            self.assertIsNone(files.resolve("sub/"))
            self.assertIsNone(files.resolve("pipe.html"))
            self.assertIsNotNone(files.resolve("ok.html"))




class PngDecoderSafetyTests(unittest.TestCase):
    def test_hostile_pngs_are_rejected(self):
        import struct
        import zlib
        from onionlab_app.captcha import circle
        from onionlab_app.config import ConfigError

        def png(ihdr, idat):
            def chunk(tag, data):
                return struct.pack(">I", len(data)) + tag + data + struct.pack(
                    ">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
            return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + \
                chunk(b"IEND", b"")
        good_hdr = struct.pack(">IIBBBBB", 10, 10, 8, 2, 0, 0, 0)
        bomb = zlib.compress(b"\x00" * (50 * 1024 * 1024))       # inflates to 50 MB
        for data in (png(good_hdr[:5], b""),                       # short IHDR
                     png(good_hdr, bomb),                          # decompression bomb
                     png(good_hdr, b"not zlib"),
                     png(struct.pack(">IIBBBBB", 10, 10, 16, 2, 0, 0, 0), b"")):
            with self.assertRaises(ConfigError):
                circle.png_decode(data)

    def test_numeric_options_validated(self):
        from onionlab_app.captcha.circle import OpenCircleCaptcha
        from onionlab_app.config import ConfigError
        with tempfile.TemporaryDirectory() as d:
            for bad in ({"ttl_seconds": "x"}, {"ttl_seconds": "0"}, {"max_pending": "5"}):
                with self.assertRaises(ConfigError):
                    OpenCircleCaptcha(bad, d)




class Round3ResponseTests(unittest.TestCase):
    def _serve(self, app):
        from onionlab_app.server import Limits, Server
        srv = Server(app, limits=Limits(max_response_bytes=1000))
        a, b = socket.socketpair()
        try:
            srv._run_app(a, {"REQUEST_METHOD": "GET"}, "GET")
            a.close()
            return b.recv(65536)
        finally:
            b.close()

    def test_write_callable_is_capped(self):
        def app(environ, start_response):
            write = start_response("200 OK", [("Content-Type", "text/plain")])
            write(b"x" * 2000)
            return []
        self.assertTrue(self._serve(app).startswith(b"HTTP/1.1 500"))

    def test_header_injection_refused(self):
        def app(environ, start_response):
            start_response("200 OK", [("X-A", "1\r\nSet-Cookie: evil=1")])
            return [b"hi"]
        reply = self._serve(app)
        self.assertTrue(reply.startswith(b"HTTP/1.1 500"))
        self.assertNotIn(b"evil", reply)


if __name__ == "__main__":
    unittest.main()
