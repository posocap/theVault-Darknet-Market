"""The demo site: hello world + registration + sign-in, protected by the
configured captcha and auth backend.

This file is the reference for writing your own site factory. A factory is
``create_app(ctx) -> WSGI callable``; ``ctx`` (config.Context) hands you the
configured captcha, auth backend, templates and CSRF helper.

Sign-in is chosen in ``[auth]``:

    login     = password   password only (default)
                key        OpenPGP or SSH key: the visitor signs a challenge
                both       password AND key (two factors)
                either     each account chooses: password, key, or both
    usernames = custom     the visitor picks one (default)
                suggested  a random one is filled in; the visitor may change it
                assigned   a random one is given and must be used
"""

from __future__ import annotations

import collections
import hashlib
import hmac
import secrets
import threading
import time

from .auth import keys as keymod
from .auth.names import NameGenerator
from .captcha import token as derive_token
from .web import Markup, Request, Response, Router, StaticFiles, WsgiApp, escape, redirect, \
    text_response

SESSION_COOKIE = "session"
LOGIN_MODES = ("password", "key", "both", "either")
USERNAME_MODES = ("custom", "suggested", "assigned")
CHALLENGE_TTL = 600
MAX_CHALLENGES = 20000
MAX_REGISTRATIONS = 2000      # pending key registrations (each holds a public key)
MAX_VERIFYING = 2             # signature checks running at once
NAME_TTL = 3600


class SiteConfigError(ValueError):
    pass


def settings(ctx) -> tuple:
    """(login mode, username mode) from [auth], validated."""
    cfg = ctx.config
    login = cfg.get("auth", "login", fallback="password").strip() or "password"
    names = cfg.get("auth", "usernames", fallback="custom").strip() or "custom"
    if login not in LOGIN_MODES:
        raise SiteConfigError("[auth] login must be one of: %s" % ", ".join(LOGIN_MODES))
    if names not in USERNAME_MODES:
        raise SiteConfigError("[auth] usernames must be one of: %s" % ", ".join(USERNAME_MODES))
    if login != "password" and ctx.auth.enabled:
        for name in ("key_for", "user_key", "throttled", "record_attempt"):
            if not callable(getattr(ctx.auth, name, None)):
                raise SiteConfigError("[auth] login = %s needs an auth backend with key support "
                                      "(%s() is missing)" % (login, name))
    return login, names


class Challenges:
    """Pending signature challenges: in memory, single use, bounded, expiring."""

    def __init__(self, limit: int = MAX_CHALLENGES):
        self.limit = limit
        self._items: "collections.OrderedDict[str, dict]" = collections.OrderedDict()
        self._lock = threading.Lock()

    def add(self, **entry) -> str:
        cid = secrets.token_urlsafe(24)
        now = time.monotonic()
        entry["expires"] = now + CHALLENGE_TTL
        with self._lock:
            self._items[cid] = entry
            while self._items:
                first = next(iter(self._items.values()))
                if first["expires"] > now and len(self._items) <= self.limit:
                    break
                self._items.popitem(last=False)
        return cid

    def peek(self, cid: str):
        with self._lock:
            entry = self._items.get(cid)
        if entry is None or entry["expires"] < time.monotonic():
            return None
        return entry

    def take(self, cid: str):
        with self._lock:
            entry = self._items.pop(cid, None)
        if entry is None or entry["expires"] < time.monotonic():
            return None
        return entry


def create_app(ctx):
    t = ctx.templates
    router = Router()
    static = [StaticFiles(d) for d in ctx.static_dirs()]
    login_mode, name_mode = settings(ctx)
    auth_options = dict(ctx.config.items("auth")) if ctx.config.has_section("auth") else {}
    try:
        names = NameGenerator(auth_options, ctx.site_dir)
    except (OSError, ValueError) as exc:
        raise SiteConfigError("[auth] %s" % exc)
    challenges = Challenges()
    registrations = Challenges(MAX_REGISTRATIONS)
    verifying = threading.BoundedSemaphore(MAX_VERIFYING)
    # A key nobody holds: unknown usernames are checked against it, so they
    # take as long as real ones (no enumeration by timing).
    dummy_key = keymod.parse_public_key(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG/dXSeuIfBmWpU8GyC1LH3ln31l3T/KbHsYJQpRRGgS")
    secret = hmac.new(ctx.csrf.secret, b"demo-site", hashlib.sha256).digest()
    namespace = derive_token(secret, "sign-namespace", 10)    # ssh-keygen -n
    site_id = derive_token(secret, "site-id", 12)             # named in every challenge
    captcha_failed = getattr(ctx.captcha, "failure_message",
                             "The check below the form was not solved. Please try again.")

    # ------------------------------------------------------------ helpers
    def current_user(req: Request):
        return ctx.auth.session_user(req.cookies.get(SESSION_COOKIE, ""))

    def render(req: Request, title: str, template: str, status: int = 200, **values) -> Response:
        new_cookies: list = []
        token = ctx.csrf.token(req, new_cookies)
        user = current_user(req) if ctx.auth.enabled else None
        if not ctx.auth.enabled:
            nav = Markup("")
        elif user:
            nav = t.render("nav_user.html", username=user.username, csrf_token=token)
        else:
            nav = t.render("nav_guest.html")
        body = t.render(template, csrf_token=token, site_title=ctx.title, **values)
        resp = Response(t.render("base.html", title=title, site_title=ctx.title,
                                 nav=nav, content=body), status)
        for name, value in new_cookies:
            resp.set_cookie(name, value)
        return resp

    def error_html(message):
        return t.render("error.html", message=message) if message else Markup("")

    def signed_name(name: str) -> str:
        expires = str(int(time.time()) + NAME_TTL)
        mac = hmac.new(secret, ("name|%s|%s" % (name, expires)).encode(),
                       hashlib.sha256).hexdigest()[:32]
        return "%s|%s|%s" % (name, expires, mac)

    def assigned_name(form: dict):
        """The username this site assigned in the form (None if forged/expired)."""
        name, _sep, rest = form.get("assigned", "").partition("|")
        expires, _sep, mac = rest.partition("|")
        good = hmac.new(secret, ("name|%s|%s" % (name, expires)).encode(),
                        hashlib.sha256).hexdigest()[:32]
        if not (name and expires.isdigit() and hmac.compare_digest(mac, good)):
            return None
        return name if int(expires) >= time.time() else None

    # ------------------------------------------------------- form fragments
    def username_field(value: str, registering: bool) -> Markup:
        if registering and name_mode == "assigned":
            name = value or names.generate()
            return Markup(
                '<label>Your username (assigned)</label>'
                '<p class="assigned"><strong>%s</strong> <a href="/register">another</a></p>'
                '<input type="hidden" name="assigned" value="%s">'
                '<p class="muted">Write it down: it cannot be changed or recovered.</p>'
                % (escape(name), escape(signed_name(name))))
        if registering and name_mode == "suggested" and not value:
            value = names.generate()
        hint = " (suggested, you may change it)" if registering and name_mode == "suggested" else ""
        pattern = ' minlength="3" pattern="[a-z0-9_]{3,32}"' if registering else ""
        return Markup(
            '<label for="username">Username%s</label>'
            '<input id="username" name="username" value="%s" required maxlength="32"%s '
            'autocapitalize="none" spellcheck="false" autocomplete="username">'
            % (hint, escape(value), pattern))

    def password_fields(registering: bool, optional: bool) -> Markup:
        req_attr = "" if optional else " required"
        if not registering:
            label = "Password (leave empty to sign in with your key)" if optional else "Password"
            return Markup(
                '<label for="password">%s</label>'
                '<input id="password" name="password" type="password"%s maxlength="256" '
                'autocomplete="current-password">' % (label, req_attr))
        extra = " (optional if you add a key)" if optional else ""
        return Markup(
            '<label for="password">Password (at least 10 characters)%s</label>'
            '<input id="password" name="password" type="password"%s maxlength="256" '
            'autocomplete="new-password">'
            '<label for="password_confirm">Repeat password</label>'
            '<input id="password_confirm" name="password_confirm" type="password"%s '
            'maxlength="256" autocomplete="new-password">' % (extra, req_attr, req_attr))

    def key_field(optional: bool, value: str = "") -> Markup:
        extra = " (optional if you set a password)" if optional else ""
        return Markup(
            '<label for="public_key">Public key%s: OpenPGP (<code>gpg --armor --export</code>) '
            'or SSH (<code>~/.ssh/id_ed25519.pub</code>)</label>'
            '<textarea id="public_key" name="public_key" rows="6" spellcheck="false"%s>%s'
            '</textarea>' % (extra, "" if optional else " required", escape(value)))

    def register_form(req, error="", status=200, username="", public_key=""):
        fields = username_field(username, True)
        if login_mode in ("password", "both", "either"):
            fields += password_fields(True, login_mode == "either")
        if login_mode in ("key", "both", "either"):
            fields += key_field(login_mode == "either", public_key)
        cap = ctx.captcha.challenge()
        # The captcha image submits the form, so the button is only needed
        # when there is no captcha (provider = none).
        submit = Markup("") if str(cap).strip() else \
            Markup('<button type="submit">Create account</button>')
        return render(req, "Create account", "register.html", status, error=error_html(error),
                      fields=Markup(fields), captcha=cap, submit=submit)

    def login_form(req, error="", status=200, username=""):
        fields = username_field(username, False)
        if login_mode in ("password", "both", "either"):
            fields += password_fields(False, login_mode == "either")
        note = {"key": "Next you will sign a short text with your key.",
                "both": "After your password you will sign a short text with your key.",
                "either": "Without a password you will sign a short text with your key next.",
                }.get(login_mode, "")
        cap = ctx.captcha.challenge()
        submit = Markup("") if str(cap).strip() else \
            Markup('<button type="submit">Sign in</button>')
        return render(req, "Sign in", "login.html", status, error=error_html(error),
                      fields=Markup(fields), note=note, captcha=cap, submit=submit)

    def challenge_page(req, cid: str, entry: dict, error="", status=200):
        heading = "Confirm your key" if entry["purpose"] == "register" else "Sign in with your key"
        return render(req, heading, "sign.html", status, error=error_html(error),
                      heading=heading, challenge=entry["message"], challenge_id=cid,
                      namespace=namespace,
                      action="/register/confirm" if entry["purpose"] == "register"
                      else "/login/confirm")

    def site_name(req) -> str:
        """The onion address the visitor typed (shown, so a signer can see a
        challenge was not relayed from another site), plus this install's ID."""
        host = req.environ.get("HTTP_HOST", "").split(":")[0].lower()
        if not (host.endswith(".onion") and len(host) == 62 and host[:56].isalnum()):
            host = "this site"
        return "%s (id %s)" % (host, site_id)

    def new_challenge(req, purpose: str, username: str, **extra):
        message = "%s %s\nsite: %s\nuser: %s\ncode: %s\nissued: %s UTC\n" % (
            ctx.title, "registration" if purpose == "register" else "sign-in", site_name(req),
            username, secrets.token_urlsafe(18), time.strftime("%Y-%m-%d %H:%M", time.gmtime()))
        entry = dict(purpose=purpose, username=username, message=message, **extra)
        store = registrations if purpose == "register" else challenges
        return store.add(**entry), entry

    def check_signature(key, signature: str, message: str) -> bool:
        with verifying:                   # bounded CPU for unauthenticated work
            return keymod.verify(key, signature, message, namespace)

    # --------------------------------------------------------------- pages
    def home(req):
        user = current_user(req) if ctx.auth.enabled else None
        greeting = ("Signed in as %s." % user.username) if user else ""
        return render(req, ctx.title, "home.html", greeting=greeting)

    def register_get(req):
        return register_form(req)

    def register_post(req):
        form = req.form
        typed = form.get("username", "")
        public_key = form.get("public_key", "")[:keymod.MAX_KEY_TEXT]
        if not ctx.csrf.valid(req):
            return register_form(req, "Your form expired. Please try again.", 400, typed, public_key)
        # Captcha before anything expensive (password hashing).
        if not ctx.captcha.verify(form):
            return register_form(req, captcha_failed, 400, typed, public_key)
        if name_mode == "assigned":
            username = assigned_name(form)
            if username is None:
                return register_form(req, "That username offer expired; here is a new one.", 400,
                                     "", public_key)
        else:
            username = typed
        password = form.get("password", "") if login_mode != "key" else ""
        if password != form.get("password_confirm", "") and login_mode != "key":
            return register_form(req, "The passwords do not match.", 400,
                                 username if name_mode != "assigned" else "", public_key)
        want_key = login_mode in ("key", "both") or (login_mode == "either" and public_key.strip())
        if login_mode == "either" and not password and not public_key.strip():
            return register_form(req, "Set a password, add a key, or both.", 400, typed)
        if want_key:
            try:
                parsed = keymod.parse_public_key(public_key)
            except keymod.KeyError_ as exc:
                return register_form(req, str(exc), 400, typed, public_key)
            precheck = getattr(ctx.auth, "precheck", None)
            error = precheck(username, password, True) if precheck else None
            if error:
                return register_form(req, error, 400, typed, public_key)
            # Hash now: the plain password is not kept while they sign.
            hasher = getattr(ctx.auth, "hash_new_password", None)
            secret_pw = {"password_hash": hasher(password)} if (password and hasher) \
                else {"password": password}
            # Prove the key is theirs before the account exists.
            cid, entry = new_challenge(req, "register", username, public_key=parsed.text,
                                       **secret_pw)
            return challenge_page(req, cid, entry)
        error = ctx.auth.register(username, password)
        if error:
            return register_form(req, error, 400, typed)
        return _signed_in(ctx.auth.authenticate(username, password))

    def register_confirm(req):
        form = req.form
        cid = form.get("challenge_id", "")
        if not ctx.csrf.valid(req):
            return register_form(req, "Your form expired. Please try again.", 400)
        entry = registrations.peek(cid)
        if entry is None or entry["purpose"] != "register":
            return register_form(req, "That confirmation expired. Please start again.", 400)
        key = keymod.parse_public_key(entry["public_key"])
        if not check_signature(key, form.get("signature", ""), entry["message"]):
            entry["tries"] = entry.get("tries", 0) + 1
            if entry["tries"] >= 5:
                registrations.take(cid)
                return register_form(req, "Too many wrong signatures. Please start again.", 400)
            return challenge_page(req, cid, entry, "That signature does not match the key and "
                                  "text shown. Sign the exact text and paste the whole output.",
                                  400)
        if registrations.take(cid) is None:          # a concurrent confirm got it first
            return register_form(req, "That confirmation expired. Please start again.", 400)
        if "password_hash" in entry:
            error = ctx.auth.register(entry["username"], "", entry["public_key"],
                                      password_hash=entry["password_hash"])
        else:
            error = ctx.auth.register(entry["username"], entry["password"], entry["public_key"])
        if error:
            return register_form(req, error, 400)
        found = ctx.auth.key_for(entry["username"])
        return _signed_in(found[0] if found else None)

    def login_get(req):
        return login_form(req)

    def login_post(req):
        form = req.form
        username = form.get("username", "")[:64]
        password = form.get("password", "")
        if not ctx.csrf.valid(req):
            return login_form(req, "Your form expired. Please try again.", 400, username)
        if not ctx.captcha.verify(form):
            return login_form(req, captcha_failed, 400, username)
        if login_mode == "password" or (login_mode == "either" and password):
            user = ctx.auth.authenticate(username, password)
            if user is None:
                return login_form(req, "Invalid username or password.", 400, username)
            return _signed_in(user)
        password_user = None
        if login_mode == "both":
            password_user = ctx.auth.authenticate(username, password)
            if password_user is None:
                return login_form(req, "Invalid username or password.", 400, username)
        # A challenge is issued for any name, so it does not reveal which exist.
        cid, entry = new_challenge(req, "login", username.strip().lower(),
                                   password_user=password_user)
        return challenge_page(req, cid, entry)

    def login_confirm(req):
        form = req.form
        cid = form.get("challenge_id", "")
        if not ctx.csrf.valid(req):
            return login_form(req, "Your form expired. Please try again.", 400)
        entry = challenges.take(cid)          # single use, signed or not
        if entry is None or entry["purpose"] != "login":
            return login_form(req, "That sign-in expired. Please start again.", 400)
        username = entry["username"]
        if ctx.auth.throttled(username):
            return login_form(req, "Too many attempts. Please wait a while.", 400, username)
        found = ctx.auth.key_for(username)
        ok = False
        if found is not None:
            user, key_text = found
            try:
                ok = check_signature(keymod.parse_public_key(key_text),
                                     form.get("signature", ""), entry["message"])
            except keymod.KeyError_:
                ok = False
            if entry.get("password_user") is not None and entry["password_user"].id != user.id:
                ok = False
        else:
            check_signature(dummy_key, form.get("signature", ""), entry["message"])
        ctx.auth.record_attempt(username, ok)
        if not ok:
            return login_form(req, "Sign-in failed: wrong username, no key on this account, or "
                              "the signature did not match. Please start again.", 400, username)
        return _signed_in(found[0])

    def _signed_in(user):
        resp = redirect("/account")
        if user is not None:  # fresh token on every sign-in (no session fixation)
            resp.set_cookie(SESSION_COOKIE, ctx.auth.create_session(user))
        return resp

    def logout_post(req):
        if ctx.csrf.valid(req):
            ctx.auth.end_session(req.cookies.get(SESSION_COOKIE, ""))
        return redirect("/").delete_cookie(SESSION_COOKIE)

    def account(req):
        user = current_user(req)
        if user is None:
            return redirect("/login")
        key_info = ""
        if login_mode != "password":
            key_text = ctx.auth.user_key(user)
            if key_text:
                try:
                    parsed = keymod.parse_public_key(key_text)
                    key_info = "Your %s key: %s" % (parsed.label, parsed.fingerprint)
                except keymod.KeyError_:
                    key_info = ""
        return render(req, "Your account", "account.html", username=user.username,
                      key_info=key_info)

    def static_file(req):
        rel = req.path[len("/static/"):]
        for files in static:
            resp = files.response(rel)
            if resp is not None:
                return resp
        return text_response("404 Not Found\n", 404)

    router.add("/", home)
    router.add_prefix("/static/", static_file)
    for prefix, handler in ctx.captcha.routes().items():
        router.add_prefix(prefix, handler)
    if ctx.auth.enabled:
        router.add("/register", register_get)
        router.add("/register", register_post, methods=("POST",))
        router.add("/login", login_get)
        router.add("/login", login_post, methods=("POST",))
        router.add("/logout", logout_post, methods=("POST",))
        router.add("/account", account)
        if login_mode != "password":
            router.add("/register/confirm", register_confirm, methods=("POST",))
            router.add("/login/confirm", login_confirm, methods=("POST",))
    router.not_found = lambda req: render(req, "Not found", "not_found.html", 404)
    return WsgiApp(router, ctx.security_headers)
