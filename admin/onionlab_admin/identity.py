"""Onion service identity: validate, import (e.g. a vanity key) and export.

Vanity addresses are *generated elsewhere* — use mkp224o on your own computer
(https://github.com/cathugger/mkp224o); grinding keys on the server would
burn its CPU for hours. Then import the directory mkp224o (or tor) wrote:

    sudo onionlab identity import ./myprefixabc...xyz.onion/

Everything is checked before the live key is touched: tor's file headers,
the public key *derived* from the secret key (pure-Python ed25519 scalar
multiplication), the public key file, and the address checksum.
"""

from __future__ import annotations

import base64
import hashlib
import os
import shutil
import time

from .common import HS_DIR, STATE_DIR, TOR_USER, Fatal, ensure_dir, write_file

SECRET_HEADER = b"== ed25519v1-secret: type0 ==\x00\x00\x00"
PUBLIC_HEADER = b"== ed25519v1-public: type0 ==\x00\x00\x00"
KEY_FILES = ("hs_ed25519_secret_key", "hs_ed25519_public_key")

# ------------------------------------------------------------ ed25519 (RFC 8032)
_P = 2 ** 255 - 19
_D = -121665 * pow(121666, _P - 2, _P) % _P
_GY = 4 * pow(5, _P - 2, _P) % _P


def _recover_x(y: int, sign: int) -> int:
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * pow(2, (_P - 1) // 4, _P) % _P
    if x & 1 != sign:
        x = _P - x
    return x


_G = (_recover_x(_GY, 0), _GY, 1, _recover_x(_GY, 0) * _GY % _P)


def _add(a, b):
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    A = (y1 - x1) * (y2 - x2) % _P
    B = (y1 + x1) * (y2 + x2) % _P
    C = 2 * t1 * t2 * _D % _P
    D = 2 * z1 * z2 % _P
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _P, G * H % _P, F * G % _P, E * H % _P)


def _mul(scalar: int, point):
    result = (0, 1, 1, 0)
    while scalar:
        if scalar & 1:
            result = _add(result, point)
        point = _add(point, point)
        scalar >>= 1
    return result


def _compress(point) -> bytes:
    x, y, z, _t = point
    zi = pow(z, _P - 2, _P)
    x, y = x * zi % _P, y * zi % _P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def public_from_expanded_secret(expanded: bytes) -> bytes:
    """tor stores the 64-byte *expanded* key: clamped scalar || prefix."""
    return _compress(_mul(int.from_bytes(expanded[:32], "little"), _G))


def onion_address(public: bytes) -> str:
    version = b"\x03"
    checksum = hashlib.sha3_256(b".onion checksum" + public + version).digest()[:2]
    return base64.b32encode(public + checksum + version).decode().lower() + ".onion"


# ------------------------------------------------------------ validation
def read_identity(src: str) -> dict:
    """Validate an identity directory; return {address, secret, public}."""
    if not os.path.isdir(src):
        raise Fatal("%s is not a directory (expected tor's or mkp224o's key directory)" % src)
    try:
        with open(os.path.join(src, "hs_ed25519_secret_key"), "rb") as fh:
            secret = fh.read()
    except OSError as exc:
        raise Fatal("cannot read hs_ed25519_secret_key: %s" % exc)
    if len(secret) != 96 or not secret.startswith(SECRET_HEADER):
        raise Fatal("hs_ed25519_secret_key is not a tor v3 onion secret key")
    expanded = secret[32:]
    scalar = expanded[:32]
    if scalar[0] & 7 or scalar[31] & 128 or not scalar[31] & 64:
        raise Fatal("hs_ed25519_secret_key holds an invalid (unclamped) ed25519 scalar")
    public = public_from_expanded_secret(expanded)
    address = onion_address(public)
    pub_path = os.path.join(src, "hs_ed25519_public_key")
    if os.path.exists(pub_path):
        with open(pub_path, "rb") as fh:
            pub_file = fh.read()
        if pub_file != PUBLIC_HEADER + public:
            raise Fatal("hs_ed25519_public_key does not match the secret key")
    host_path = os.path.join(src, "hostname")
    if os.path.exists(host_path):
        with open(host_path, encoding="ascii", errors="replace") as fh:
            if fh.read().strip() != address:
                raise Fatal("hostname file does not match the secret key (%s)" % address)
    return {"address": address, "secret": secret, "public": PUBLIC_HEADER + public}


# ------------------------------------------------------------ install / backup
def backup_current() -> str | None:
    """Copy the live key files to a timestamped root-only backup dir."""
    if not os.path.exists(os.path.join(HS_DIR, "hs_ed25519_secret_key")):
        return None
    dest = os.path.join(STATE_DIR, "identity-backup-" + time.strftime("%Y%m%d-%H%M%S"))
    ensure_dir(STATE_DIR, 0o700)
    os.makedirs(dest, mode=0o700)
    for name in KEY_FILES + ("hostname",):
        src = os.path.join(HS_DIR, name)
        if os.path.exists(src):
            shutil.copy2(src, os.path.join(dest, name))
            os.chown(os.path.join(dest, name), 0, 0)
            os.chmod(os.path.join(dest, name), 0o600)
    return dest


def install_identity(identity: dict) -> None:
    """Write a validated identity into the HS dir (tor must be stopped)."""
    ensure_dir(HS_DIR, 0o700, TOR_USER)
    write_file(os.path.join(HS_DIR, "hs_ed25519_secret_key"), identity["secret"], 0o600,
               TOR_USER, TOR_USER)
    write_file(os.path.join(HS_DIR, "hs_ed25519_public_key"), identity["public"], 0o600,
               TOR_USER, TOR_USER)
    write_file(os.path.join(HS_DIR, "hostname"), identity["address"] + "\n", 0o600,
               TOR_USER, TOR_USER)


def export_identity(dest: str) -> str:
    if os.path.exists(dest):
        raise Fatal("%s already exists; choose a new path" % dest)
    identity = read_identity(HS_DIR)
    os.makedirs(dest, mode=0o700)
    write_file(os.path.join(dest, "hs_ed25519_secret_key"), identity["secret"], 0o600)
    write_file(os.path.join(dest, "hs_ed25519_public_key"), identity["public"], 0o600)
    write_file(os.path.join(dest, "hostname"), identity["address"] + "\n", 0o600)
    return identity["address"]
