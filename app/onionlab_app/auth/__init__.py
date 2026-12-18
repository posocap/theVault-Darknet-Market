"""Account backends.

Interface (implement these methods to plug in your own user store — e.g.
PostgreSQL, LDAP, an existing site's database — and point ``[auth] backend``
in onionlab.ini at ``yourmodule:YourClass``):

    class MyAuth:
        enabled = True
        def __init__(self, options: dict, state_dir: str): ...
        def register(self, username: str, password: str,
                     public_key: str | None = None) -> str | None:
            '''Create an account (password, public key, or both). Return
            None on success or a short, user-presentable error message.'''
        def authenticate(self, username: str, password: str) -> User | None:
            '''Return the User for valid credentials, else None. Must take
            about the same time for unknown users and wrong passwords.'''
        def create_session(self, user: User) -> str:
            '''Return a new opaque, unguessable session token.'''
        def session_user(self, token: str) -> User | None:
            '''Resolve a session token (None if unknown or expired).'''
        def end_session(self, token: str) -> None: ...

Built-in backends: ``sqlite`` (below) and ``none`` (accounts disabled).
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class User:
    id: int
    username: str


class NoAuth:
    """Accounts disabled: the demo then serves only the public pages."""

    enabled = False

    def __init__(self, options: dict, state_dir: str):
        pass

    def register(self, username, password, public_key=None):
        return "Registration is disabled."

    def authenticate(self, username, password):
        return None

    def create_session(self, user):
        raise RuntimeError("accounts are disabled")

    def session_user(self, token):
        return None

    def end_session(self, token):
        return None


BUILTIN = {
    "none": "onionlab_app.auth:NoAuth",
    "sqlite": "onionlab_app.auth.sqlite:SQLiteAuth",
}
