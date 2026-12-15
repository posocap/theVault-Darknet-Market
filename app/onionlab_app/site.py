"""The demo site: hello world + registration + sign-in, protected by the
configured captcha and auth backend.

This file is the reference for writing your own site factory. A factory is
``create_app(ctx) -> WSGI callable``; ``ctx`` (config.Context) hands you the
configured captcha, auth backend, templates and CSRF helper.
"""

from __future__ import annotations

from .web import Markup, Request, Response, Router, StaticFiles, WsgiApp, redirect, text_response

SESSION_COOKIE = "session"


def create_app(ctx):
    t = ctx.templates
    router = Router()
    static = [StaticFiles(d) for d in ctx.static_dirs()]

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

    def form_page(req, title, template, error="", status=200, **values):
        error_html = t.render("error.html", message=error) if error else Markup("")
        return render(req, title, template, status, error=error_html,
                      captcha=ctx.captcha.challenge(), **values)

    def rejected(req, title, template, message, **values):
        return form_page(req, title, template, message, 400, **values)

    # --------------------------------------------------------------- pages
    def home(req):
        user = current_user(req) if ctx.auth.enabled else None
        greeting = ("Signed in as %s." % user.username) if user else ""
        return render(req, ctx.title, "home.html", greeting=greeting)

    def register_get(req):
        return form_page(req, "Create account", "register.html", username="")

    def register_post(req):
        form = req.form
        username = form.get("username", "")
        if not ctx.csrf.valid(req):
            return rejected(req, "Create account", "register.html",
                            "Your form expired. Please try again.", username=username)
        # Captcha before anything expensive (password hashing).
        if not ctx.captcha.verify(form):
            return rejected(req, "Create account", "register.html",
                            "The characters did not match. Please try again.", username=username)
        if form.get("password", "") != form.get("password_confirm", ""):
            return rejected(req, "Create account", "register.html",
                            "The passwords do not match.", username=username)
        error = ctx.auth.register(username, form.get("password", ""))
        if error:
            return rejected(req, "Create account", "register.html", error, username=username)
        user = ctx.auth.authenticate(username, form.get("password", ""))
        return _signed_in(user)

    def login_get(req):
        return form_page(req, "Sign in", "login.html", username="")

    def login_post(req):
        form = req.form
        username = form.get("username", "")
        if not ctx.csrf.valid(req):
            return rejected(req, "Sign in", "login.html",
                            "Your form expired. Please try again.", username=username)
        if not ctx.captcha.verify(form):
            return rejected(req, "Sign in", "login.html",
                            "The characters did not match. Please try again.", username=username)
        user = ctx.auth.authenticate(username, form.get("password", ""))
        if user is None:
            return rejected(req, "Sign in", "login.html",
                            "Invalid username or password.", username=username)
        return _signed_in(user)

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
        return render(req, "Your account", "account.html", username=user.username)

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
    router.not_found = lambda req: render(req, "Not found", "not_found.html", 404)
    return WsgiApp(router, ctx.security_headers)
