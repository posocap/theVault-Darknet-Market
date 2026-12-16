"""Built-in account backend: SQLite (stdlib) + scrypt password hashing.

Intentionally simple, but the security-relevant parts are done properly:

  * scrypt (memory-hard KDF, stdlib ``hashlib.scrypt``) with a per-user salt;
    parameters are stored with each hash so they can be raised later
  * bounded hashing concurrency, so a flood of logins cannot exhaust memory
  * constant-time verification; unknown users cost the same as wrong
    passwords (no username enumeration by timing)
  * sessions are 256-bit random tokens; only their SHA-256 is stored, so a
    leaked database does not yield usable sessions
  * idle and absolute session expiry
  * no e-mail, no IP addresses, no personal data stored at all
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import threading
import time

from . import User

USERNAME_RE = re.compile(r"^[a-z0-9_]{3,32}$")
MIN_PASSWORD, MAX_PASSWORD = 10, 256

# scrypt cost: N=2^15, r=8 -> 32 MiB and ~50-100 ms per hash on a small VPS.
SCRYPT_N_LOG2, SCRYPT_R, SCRYPT_P, SCRYPT_DKLEN = 15, 8, 1, 32
_SCRYPT_MAXMEM = 64 * 1024 * 1024

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id        INTEGER PRIMARY KEY,
    username  TEXT NOT NULL UNIQUE,
    pw_hash   TEXT NOT NULL,
    created   INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash BLOB PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created    INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
"""


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2 ** SCRYPT_N_LOG2,
                            r=SCRYPT_R, p=SCRYPT_P, dklen=SCRYPT_DKLEN, maxmem=_SCRYPT_MAXMEM)
    return "scrypt$%d$%d$%d$%s$%s" % (SCRYPT_N_LOG2, SCRYPT_R, SCRYPT_P,
                                      base64.b64encode(salt).decode(),
                                      base64.b64encode(digest).decode())


def verify_password(password: str, encoded: str) -> bool:
    try:
        scheme, n_log2, r, p, salt_b64, digest_b64 = encoded.split("$")
        n_log2, r, p = int(n_log2), int(r), int(p)
        if scheme != "scrypt" or not (10 <= n_log2 <= 20 and 1 <= r <= 16 and 1 <= p <= 4):
            return False  # refuse absurd parameters (a tampered DB must not DoS us)
        salt, expected = base64.b64decode(salt_b64), base64.b64decode(digest_b64)
        digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2 ** n_log2, r=r, p=p,
                                dklen=len(expected), maxmem=_SCRYPT_MAXMEM)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest, expected)


class SQLiteAuth:
    enabled = True

    def __init__(self, options: dict, state_dir: str):
        self.path = options.get("database") or os.path.join(state_dir, "accounts.db")
        self.idle_timeout = int(options.get("session_idle_seconds", 2 * 3600))
        self.max_age = int(options.get("session_max_seconds", 24 * 3600))
        self._hash_slots = threading.BoundedSemaphore(int(options.get("max_concurrent_hashes", 2)))
        self.max_accounts = int(options.get("max_accounts", 100000))
        # Per-username failed-login throttle (in memory; applies to unknown
        # names exactly like real ones, so it reveals nothing).
        self._fails: dict = {}
        self._fails_lock = threading.Lock()
        self._dummy_hash = hash_password(secrets.token_urlsafe(16))
        db = self._connect()
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)
        finally:
            db.close()

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=10000")
        return db

    # ------------------------------------------------------------ accounts
    @staticmethod
    def normalize(username: str) -> str:
        return username.strip().lower()

    def register(self, username: str, password: str):
        username = self.normalize(username)
        if not USERNAME_RE.match(username):
            return "Username: 3-32 characters, lowercase letters, digits or underscore."
        if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
            return "Password: %d-%d characters." % (MIN_PASSWORD, MAX_PASSWORD)
        if password.strip().lower() == username:
            return "Password must not be your username."
        db = self._connect()
        try:
            if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] >= self.max_accounts:
                return "Registration is closed."
        finally:
            db.close()
        with self._hash_slots:
            pw_hash = hash_password(password)
        db = self._connect()
        try:
            db.execute("INSERT INTO users(username, pw_hash, created) VALUES (?,?,?)",
                       (username, pw_hash, int(time.time())))
        except sqlite3.IntegrityError:
            return "That username is taken."
        finally:
            db.close()
        return None

    FAIL_FREE, LOCK_BASE, LOCK_MAX, FAILS_TRACKED = 5, 60, 3600, 50000

    def _locked(self, username: str) -> bool:
        with self._fails_lock:
            entry = self._fails.get(username)
            return bool(entry and entry[1] > time.monotonic())

    def _record(self, username: str, success: bool) -> None:
        with self._fails_lock:
            if success:
                self._fails.pop(username, None)
                return
            count = self._fails.get(username, (0, 0))[0] + 1
            until = 0
            if count >= self.FAIL_FREE:
                until = time.monotonic() + min(self.LOCK_MAX,
                                               self.LOCK_BASE * 2 ** (count - self.FAIL_FREE))
            if len(self._fails) >= self.FAILS_TRACKED and username not in self._fails:
                self._fails.pop(next(iter(self._fails)))
            self._fails[username] = (count, until)

    def authenticate(self, username: str, password: str):
        username = self.normalize(username)
        if not USERNAME_RE.match(username):
            username = ""            # never track arbitrary strings (memory)
        if username and self._locked(username):
            return None                       # too many failures: try later
        row = None
        if USERNAME_RE.match(username) and len(password) <= MAX_PASSWORD:
            db = self._connect()
            try:
                row = db.execute("SELECT id, username, pw_hash FROM users WHERE username=?",
                                 (username,)).fetchone()
            finally:
                db.close()
        with self._hash_slots:
            ok = verify_password(password[:MAX_PASSWORD], row[2] if row else self._dummy_hash)
        if username:
            self._record(username, bool(row and ok))
        if not (row and ok):
            return None
        if not row[2].startswith("scrypt$%d$%d$%d$" % (SCRYPT_N_LOG2, SCRYPT_R, SCRYPT_P)):
            # Stored with older parameters: upgrade it now that we have the password.
            with self._hash_slots:
                fresh = hash_password(password[:MAX_PASSWORD])
            db = self._connect()
            try:
                db.execute("UPDATE users SET pw_hash=? WHERE id=?", (fresh, row[0]))
            finally:
                db.close()
        return User(row[0], row[1])

    # ------------------------------------------------------------ sessions
    @staticmethod
    def _token_hash(token: str) -> bytes:
        return hashlib.sha256(token.encode()).digest()

    def create_session(self, user: User) -> str:
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        db = self._connect()
        try:
            db.execute("DELETE FROM sessions WHERE last_seen < ? OR created < ?",
                       (now - self.idle_timeout, now - self.max_age))
            db.execute("INSERT INTO sessions VALUES (?,?,?,?)",
                       (self._token_hash(token), user.id, now, now))
        finally:
            db.close()
        return token

    def session_user(self, token: str):
        if not token or len(token) > 64:
            return None
        now = int(time.time())
        db = self._connect()
        try:
            row = db.execute(
                "SELECT u.id, u.username, s.created, s.last_seen FROM sessions s "
                "JOIN users u ON u.id = s.user_id WHERE s.token_hash=?",
                (self._token_hash(token),)).fetchone()
            if row is None:
                return None
            if row[3] < now - self.idle_timeout or row[2] < now - self.max_age:
                db.execute("DELETE FROM sessions WHERE token_hash=?", (self._token_hash(token),))
                return None
            if now - row[3] > 60:  # avoid a write on every request
                db.execute("UPDATE sessions SET last_seen=? WHERE token_hash=?",
                           (now, self._token_hash(token)))
            return User(row[0], row[1])
        finally:
            db.close()

    def end_session(self, token: str) -> None:
        if not token or len(token) > 64:
            return
        db = self._connect()
        try:
            db.execute("DELETE FROM sessions WHERE token_hash=?", (self._token_hash(token),))
        finally:
            db.close()
