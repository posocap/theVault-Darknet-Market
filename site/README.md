# site/ — your customizations

Everything you change to make this demo *yours* lives in this directory. It
is copied to the server by `install.sh` and is the only place onionlab
loads your code from. The fastest way to start is the wizard:

```sh
python3 wizard.py            # answer a few questions, writes config/onionlab.ini
python3 wizard.py preview    # run your site locally at http://127.0.0.1:8080
python3 wizard.py check      # validate config and your modules
```

## What you can replace

| piece          | config key           | built-in choices    | your own                       |
|----------------|----------------------|---------------------|--------------------------------|
| whole website  | `[app] site`         | `demo`, `static`    | `module:create_app`            |
| captcha        | `[captcha] provider` | `circle`, `simple`, `none` | `module:Class`          |
| accounts       | `[auth] backend`     | `sqlite`, `none`    | `module:Class`                 |
| page look      | —                    | built-in templates  | `site/templates/*.html`        |
| styles, images | —                    | built-in style.css  | `site/static/style.css`, ...   |

`module` is a Python file in this directory (e.g. `site/my_captcha.py` is
module `my_captcha`). Extra options in a config section are passed to your
class as a dict: `[captcha] provider = my_captcha:MyCaptcha` plus
`difficulty = 3` gives `options == {"difficulty": "3"}`.

### A captcha provider

```python
from onionlab_app.web import Markup

class MyCaptcha:
    def __init__(self, options: dict, state_dir: str): ...
    def challenge(self) -> Markup: ...   # HTML inside the <form>
    def verify(self, form: dict) -> bool: ...   # single-use!
    def routes(self) -> dict: return {}  # {"/prefix/": handler(request) -> Response}
```

### An account backend

```python
from onionlab_app.auth import User

class MyAuth:
    enabled = True
    def __init__(self, options: dict, state_dir: str): ...
    def register(self, username, password, public_key=None) -> str | None: ...  # None = success
    def authenticate(self, username, password) -> User | None: ...
    def create_session(self, user) -> str: ...
    def session_user(self, token) -> User | None: ...
    def end_session(self, token) -> None: ...
    # Only for [auth] login = key | both | either:
    def key_for(self, username) -> tuple[User, str] | None: ...   # (user, public key text)
    def user_key(self, user) -> str | None: ...
    def throttled(self, username) -> bool: ...
    def record_attempt(self, username, success: bool) -> None: ...
```

`register` receives a password, a public key, or both, as `[auth] login`
requires; `password` is empty for key-only accounts. The demo checks
signatures itself (`onionlab_app.auth.keys`), so a backend only stores
the key text.

To use an external database (PostgreSQL, MySQL, ...), implement this class
with your driver. Note the app's sandbox only allows **loopback** network
connections, so run the database on the same machine (it must never be
reachable from the internet anyway).

### A whole site

`[app] site = my_site:create_app` where `create_app(ctx)` returns any WSGI
application — including a Flask or Django app. `ctx` gives you the
configured `captcha`, `auth`, `templates`, `csrf`, `state_dir` and `config`;
see `app/onionlab_app/site.py` for the reference implementation. Third-party
packages must be installed on the server (distribution packages such as
`python3-flask` are preferred: they receive security updates).

### Templates and static files

Drop a file with the same name as a built-in one into `site/templates/` or
`site/static/` to override it. Templates use `$name` placeholders and
escape every value automatically; write `$$` for a literal dollar sign.

## Rules that keep the service anonymous

- **No external resources.** Never load fonts, scripts, images or analytics
  from other sites: every such request leaks information about your visitors
  and can deanonymize the server. The default Content-Security-Policy blocks
  them; do not loosen it without a good reason.
- **No outbound connections from the app.** The sandbox blocks them; do not
  work around it. A web request from the server reveals its IP address.
- **Do not log IP addresses or circuit IDs**, and keep logs minimal.
- **Do not put identifying details in pages or files** (real names, server
  hostnames, timezone, document metadata such as EXIF or PDF authors).
