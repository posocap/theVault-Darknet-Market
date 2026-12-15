"""onionlab application: a small, modular web app served over a Tor onion service.

Layers (each replaceable, see README "Customizing"):

  server.py   hardened loopback HTTP server that runs any WSGI application
  web.py      tiny request/response/router/template toolkit used by the demo
  captcha/    CaptchaProvider interface + a simple built-in image captcha
  auth/       AuthBackend interface + a built-in SQLite account backend
  site.py     the demo site (hello world, register, login, account)
  static_site.py  serves a plain static website instead of the demo
"""

__version__ = "0.2.0"
