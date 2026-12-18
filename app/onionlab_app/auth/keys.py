"""Key sign-in: verify that a visitor signed a challenge with their key.

Standard library only. Two kinds of keys are accepted, both from tools a
visitor already has:

  * OpenPGP (GnuPG and friends): Ed25519 or RSA keys. The visitor pastes
    the output of ``gpg --clearsign`` (or ``gpg --armor --detach-sign``)
    for the challenge text.
  * SSH: ssh-ed25519 or ssh-rsa keys. The visitor pastes the output of
    ``ssh-keygen -Y sign -n <namespace>`` for the challenge text.

Only verification happens here: no private key ever reaches the server.
The registered public key is the credential; expiry and revocation
packets inside an OpenPGP block are not consulted (to retire a key, the
account changes its key).

``parse_public_key(text)`` returns a PublicKey (or raises KeyError_ with
a message for the visitor); ``verify(key, signature_text, message,
namespace)`` returns True only for a valid signature by that key over
exactly ``message``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import struct
from dataclasses import dataclass

MAX_KEY_TEXT = 64 * 1024
MAX_SIG_TEXT = 16 * 1024
MAX_SUBKEYS = 16           # signing-capable keys kept from one OpenPGP block
MIN_RSA_BITS = 2048
MAX_RSA_BITS = 8192


class KeyError_(ValueError):
    """A public key or signature the visitor gave cannot be used."""


# ===================================================================== Ed25519
# RFC 8032 verification (cofactorless, as libsodium/OpenSSH/GnuPG do).

_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _edwards_add(a, b):
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    aa = (y1 - x1) * (y2 - x2) % _P
    bb = (y1 + x1) * (y2 + x2) % _P
    cc = 2 * t1 * t2 * _D % _P
    dd = 2 * z1 * z2 % _P
    e, f, g, h = bb - aa, dd - cc, dd + cc, bb + aa
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _scalar_mult(point, scalar):
    result = (0, 1, 1, 0)
    while scalar:
        if scalar & 1:
            result = _edwards_add(result, point)
        point = _edwards_add(point, point)
        scalar >>= 1
    return result


def _decompress(data: bytes):
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    if x2 == 0:
        if sign:
            return None
        x = 0
    else:
        x = pow(x2, (_P + 3) // 8, _P)
        if (x * x - x2) % _P:
            x = x * _SQRT_M1 % _P
        if (x * x - x2) % _P:
            return None
        if (x & 1) != sign:
            x = _P - x
    return (x, y, 1, x * y % _P)


def _point_equal(a, b) -> bool:
    return ((a[0] * b[2] - b[0] * a[2]) % _P == 0
            and (a[1] * b[2] - b[1] * a[2]) % _P == 0)


_BASE_Y = 4 * pow(5, _P - 2, _P) % _P
_BASE = _decompress(_BASE_Y.to_bytes(32, "little"))


def _small_order(point) -> bool:
    """True for the 8 points of small order: as a public key one of them
    lets anyone 'sign' anything (the identity point verifies every message)."""
    p = point
    for _ in range(3):
        p = _edwards_add(p, p)
    return p[0] % _P == 0 and (p[1] - p[2]) % _P == 0


def ed25519_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    a = _decompress(public)
    r = _decompress(signature[:32])
    if a is None or r is None or _small_order(a) or _small_order(r):
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(),
                       "little") % _L
    return _point_equal(_scalar_mult(_BASE, s), _edwards_add(r, _scalar_mult(a, h)))


# ========================================================================= RSA

_DIGEST_INFO = {     # DER prefixes of DigestInfo for PKCS#1 v1.5 (RFC 8017 9.2)
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
    "sha224": bytes.fromhex("302d300d06096086480165030402040500041c"),
}


def rsa_verify(n: int, e: int, digest_name: str, digest: bytes, signature: int) -> bool:
    k = (n.bit_length() + 7) // 8
    if not 0 < signature < n:
        return False
    em = pow(signature, e, n).to_bytes(k, "big")
    t = _DIGEST_INFO[digest_name] + digest
    if k < len(t) + 11:
        return False
    expected = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return em == expected


def _check_rsa(n: int, e: int) -> None:
    if not MIN_RSA_BITS <= n.bit_length() <= MAX_RSA_BITS:
        raise KeyError_("RSA keys must be %d to %d bits." % (MIN_RSA_BITS, MAX_RSA_BITS))
    if e < 3 or e % 2 == 0 or e.bit_length() > 64:
        raise KeyError_("This RSA key has an unusable exponent.")


# ======================================================================= model

@dataclass(frozen=True)
class SubKey:
    algo: str          # "ed25519" | "rsa"
    material: tuple    # (public bytes,) or (n, e)
    key_id: bytes      # OpenPGP: last 8 bytes of the v4 fingerprint
    fingerprint: bytes


@dataclass(frozen=True)
class PublicKey:
    kind: str                 # "openpgp" | "ssh"
    keys: tuple               # SubKey, primary first
    text: str                 # normalized text, stored with the account
    fingerprint: str          # shown to the visitor

    @property
    def label(self) -> str:
        return "OpenPGP" if self.kind == "openpgp" else "SSH"


def parse_public_key(text: str) -> PublicKey:
    text = (text or "").strip()
    if not text:
        raise KeyError_("Paste your public key.")
    if len(text) > MAX_KEY_TEXT:
        raise KeyError_("That key is too large.")
    if "PRIVATE" in text.upper():
        # Anywhere in the paste: a private key appended to a public one must
        # never be stored (or even parsed).
        raise KeyError_("That contains a PRIVATE key. Never paste it anywhere; paste only the "
                        "public key.")
    if "-----BEGIN PGP PUBLIC KEY BLOCK-----" in text:
        return _openpgp_public(text)
    if text.startswith(("ssh-ed25519 ", "ssh-rsa ")):
        return _ssh_public(text)
    raise KeyError_("Paste an OpenPGP public key block (gpg --armor --export) or an SSH "
                    "public key line (ssh-ed25519 ... or ssh-rsa ...).")


def verify(key: PublicKey, signature_text: str, message: str, namespace: str) -> bool:
    """True only for a valid signature by ``key`` over ``message``."""
    signature_text = (signature_text or "").strip().replace("\r\n", "\n")
    if not signature_text or len(signature_text) > MAX_SIG_TEXT:
        return False
    try:
        if key.kind == "ssh":
            return _ssh_verify(key, signature_text, message, namespace)
        return _openpgp_verify(key, signature_text, message)
    except (KeyError_, ValueError, IndexError, struct.error, binascii.Error):
        return False


# ========================================================================= SSH

def _ssh_string(data: bytes, pos: int):
    (length,) = struct.unpack(">I", data[pos:pos + 4])
    end = pos + 4 + length
    if end > len(data):
        raise ValueError("truncated")
    return data[pos + 4:end], end


def _ssh_mpint(value: bytes) -> int:
    return int.from_bytes(value, "big")


def _ssh_key_blob(blob: bytes) -> SubKey:
    algo, pos = _ssh_string(blob, 0)
    if algo == b"ssh-ed25519":
        public, pos = _ssh_string(blob, pos)
        if len(public) != 32 or _decompress(public) is None or _small_order(_decompress(public)):
            raise KeyError_("This SSH key is malformed.")
        material = (public,)
        name = "ed25519"
    elif algo == b"ssh-rsa":
        e, pos = _ssh_string(blob, pos)
        n, pos = _ssh_string(blob, pos)
        n, e = _ssh_mpint(n), _ssh_mpint(e)
        _check_rsa(n, e)
        material = (n, e)
        name = "rsa"
    else:
        raise KeyError_("Only ssh-ed25519 and ssh-rsa keys are accepted.")
    if pos != len(blob):
        raise KeyError_("This SSH key is malformed.")
    fp = hashlib.sha256(blob).digest()
    return SubKey(name, material, fp[-8:], fp)


def _ssh_public(text: str) -> PublicKey:
    parts = text.split()
    if len(parts) < 2 or "\n" in text:
        raise KeyError_("Paste the single line of your SSH public key (the .pub file).")
    try:
        blob = base64.b64decode(parts[1], validate=True)
        sub = _ssh_key_blob(blob)
        if _ssh_string(blob, 0)[0].decode() != parts[0]:
            raise KeyError_("This SSH key is malformed.")
    except (ValueError, struct.error, binascii.Error) as exc:
        if isinstance(exc, KeyError_):
            raise
        raise KeyError_("This SSH key is malformed.")
    fingerprint = "SHA256:" + base64.b64encode(sub.fingerprint).decode().rstrip("=")
    return PublicKey("ssh", (sub,), "%s %s" % (parts[0], parts[1]), fingerprint)


def _ssh_verify(key: PublicKey, text: str, message: str, namespace: str) -> bool:
    lines = text.splitlines()
    if lines[0].strip() != "-----BEGIN SSH SIGNATURE-----" \
            or lines[-1].strip() != "-----END SSH SIGNATURE-----":
        return False
    blob = base64.b64decode("".join(l.strip() for l in lines[1:-1]), validate=True)
    if not blob.startswith(b"SSHSIG"):
        return False
    pos = 6
    (version,) = struct.unpack(">I", blob[pos:pos + 4])
    pos += 4
    if version != 1:
        return False
    pub_blob, pos = _ssh_string(blob, pos)
    ns, pos = _ssh_string(blob, pos)
    reserved, pos = _ssh_string(blob, pos)
    hash_alg, pos = _ssh_string(blob, pos)
    sig_blob, pos = _ssh_string(blob, pos)
    if pos != len(blob) or ns != namespace.encode() or hash_alg not in (b"sha256", b"sha512"):
        return False
    signer = _ssh_key_blob(pub_blob)
    if signer.fingerprint != key.keys[0].fingerprint:
        return False
    sig_type, spos = _ssh_string(sig_blob, 0)
    sig, spos = _ssh_string(sig_blob, spos)
    if spos != len(sig_blob):
        return False
    hash_fn = hashlib.sha512 if hash_alg == b"sha512" else hashlib.sha256

    def string(value: bytes) -> bytes:
        return struct.pack(">I", len(value)) + value

    # ssh-keygen signs the file's exact bytes; a saved challenge often
    # gained a final newline, so accept the text with and without one.
    for candidate in _message_variants(message):
        signed = (b"SSHSIG" + string(ns) + string(reserved) + string(hash_alg)
                  + string(hash_fn(candidate).digest()))
        if signer.algo == "ed25519":
            if sig_type == b"ssh-ed25519" and ed25519_verify(signer.material[0], signed, sig):
                return True
        else:
            digest_name = {b"rsa-sha2-256": "sha256", b"rsa-sha2-512": "sha512"}.get(sig_type)
            if digest_name and rsa_verify(signer.material[0], signer.material[1], digest_name,
                                          hashlib.new(digest_name, signed).digest(),
                                          _ssh_mpint(sig)):
                return True
    return False


def _message_variants(message: str):
    base = message.replace("\r\n", "\n").rstrip("\n")
    return (base.encode(), (base + "\n").encode())


# ===================================================================== OpenPGP

_ED25519_OID = bytes.fromhex("2b06010401da470f01")
_HASHES = {8: "sha256", 9: "sha384", 10: "sha512", 11: "sha224"}


def _dearmor(text: str, kind: str) -> bytes:
    begin, end = "-----BEGIN PGP %s-----" % kind, "-----END PGP %s-----" % kind
    start = text.find(begin)
    stop = text.find(end, start)
    if start < 0 or stop < 0:
        raise KeyError_("missing armor")
    body = text[start + len(begin):stop].strip().splitlines()
    # Armor headers (e.g. "Comment: ...") end at the first blank line.
    if any(not line.strip() for line in body):
        body = body[[i for i, line in enumerate(body) if not line.strip()][0] + 1:]
    data = "".join(line.strip() for line in body if not line.startswith("="))
    return base64.b64decode(data, validate=True)


def _packets(data: bytes):
    """Yield (tag, body) for each OpenPGP packet (RFC 9580 section 4.2)."""
    pos = 0
    while pos < len(data):
        first = data[pos]
        if not first & 0x80:
            raise KeyError_("not OpenPGP data")
        if first & 0x40:                           # new format
            tag = first & 0x3F
            l0 = data[pos + 1]
            if l0 < 192:
                length, pos = l0, pos + 2
            elif l0 < 224:
                length, pos = ((l0 - 192) << 8) + data[pos + 2] + 192, pos + 3
            elif l0 == 255:
                length, pos = struct.unpack(">I", data[pos + 2:pos + 6])[0], pos + 6
            else:
                raise KeyError_("partial-length packets are not used for keys")
        else:                                      # old format
            tag, ltype = (first >> 2) & 0x0F, first & 3
            if ltype == 3:
                raise KeyError_("indeterminate-length packets are not supported")
            size = (1, 2, 4)[ltype]
            length = int.from_bytes(data[pos + 1:pos + 1 + size], "big")
            pos += 1 + size
        if pos + length > len(data):
            raise KeyError_("truncated OpenPGP data")
        yield tag, data[pos:pos + length]
        pos += length


def _mpi(data: bytes, pos: int):
    bits = struct.unpack(">H", data[pos:pos + 2])[0]
    size = (bits + 7) // 8
    if pos + 2 + size > len(data):
        raise ValueError("truncated MPI")
    return data[pos + 2:pos + 2 + size], pos + 2 + size


def _openpgp_key(body: bytes):
    """SubKey for a v4 public (sub)key packet body, or None if its
    algorithm cannot sign here."""
    if not body or body[0] != 4:
        raise KeyError_("Only version 4 OpenPGP keys are accepted (GnuPG's default).")
    algo = body[5]
    fp = hashlib.sha1(b"\x99" + struct.pack(">H", len(body)) + body).digest()
    if algo in (1, 3):                             # RSA (sign-capable)
        n, pos = _mpi(body, 6)
        e, pos = _mpi(body, pos)
        n, e = int.from_bytes(n, "big"), int.from_bytes(e, "big")
        _check_rsa(n, e)
        return SubKey("rsa", (n, e), fp[-8:], fp)
    if algo == 22:                                 # EdDSA (legacy encoding)
        oid_len = body[6]
        oid = body[7:7 + oid_len]
        point, _pos = _mpi(body, 7 + oid_len)
        if oid != _ED25519_OID or len(point) != 33 or point[0] != 0x40:
            return None
        if _decompress(point[1:]) is None or _small_order(_decompress(point[1:])):
            raise KeyError_("This OpenPGP key is malformed.")
        return SubKey("ed25519", (point[1:],), fp[-8:], fp)
    if algo == 27:                                 # Ed25519 (RFC 9580 encoding)
        point = body[6:38]
        if len(point) != 32 or _decompress(point) is None or _small_order(_decompress(point)):
            raise KeyError_("This OpenPGP key is malformed.")
        return SubKey("ed25519", (point,), fp[-8:], fp)
    return None                                     # encryption-only (ECDH, ElGamal...)


def _armor(data: bytes) -> str:
    """ASCII armor (RFC 9580 section 6) for a public key block."""
    crc = 0xB704CE
    for byte in data:
        crc ^= byte << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    body = base64.b64encode(data).decode()
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return "\n".join(["-----BEGIN PGP PUBLIC KEY BLOCK-----", ""] + lines
                     + ["=" + base64.b64encode((crc & 0xFFFFFF).to_bytes(3, "big")).decode(),
                        "-----END PGP PUBLIC KEY BLOCK-----"])


def _new_packet(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 192:
        length = bytes((n,))
    elif n < 8384:
        length = bytes((((n - 192) >> 8) + 192, (n - 192) & 0xFF))
    else:
        length = b"\xff" + struct.pack(">I", n)
    return bytes((0xC0 | tag,)) + length + body


def _openpgp_public(text: str) -> PublicKey:
    if text.count("-----BEGIN PGP") != 1:
        raise KeyError_("Paste exactly one OpenPGP public key block and nothing else.")
    try:
        data = _dearmor(text, "PUBLIC KEY BLOCK")
        keys, primary_seen, kept = [], False, []
        for tag, body in _packets(data):
            if tag == 6:
                if primary_seen:
                    raise KeyError_("Paste exactly one public key, not several.")
                primary_seen = True
                primary_fp = hashlib.sha1(b"\x99" + struct.pack(">H", len(body)) + body).digest()
                kept.append(_new_packet(6, body))
                sub = _openpgp_key(body)
                if sub:
                    keys.append(sub)
            elif tag == 14 and primary_seen:
                sub = _openpgp_key(body)
                if sub:
                    if len(keys) >= MAX_SUBKEYS:
                        raise KeyError_("This key has too many subkeys.")
                    keys.append(sub)
                    kept.append(_new_packet(14, body))
            elif tag == 5 or tag == 7:
                raise KeyError_("That is a PRIVATE key. Never paste it anywhere; paste the "
                                "public key (gpg --armor --export).")
    except (ValueError, IndexError, struct.error, binascii.Error) as exc:
        if isinstance(exc, KeyError_) and not str(exc).startswith(("missing", "not Open",
                                                                    "truncated", "partial",
                                                                    "indeterminate")):
            raise
        raise KeyError_("This OpenPGP key block is damaged; export it again with "
                        "gpg --armor --export YOUR-KEY-ID.")
    if not primary_seen:
        raise KeyError_("No public key found in that block.")
    if not keys:
        raise KeyError_("This key cannot make signatures that the site can check (Ed25519 or "
                        "RSA signing keys are accepted).")
    fingerprint = " ".join(primary_fp.hex().upper()[i:i + 4] for i in range(0, 40, 4))
    # Stored: only the key packets, freshly armored. Nothing else from the
    # paste (user IDs, signatures, comments, anything appended) is kept.
    return PublicKey("openpgp", tuple(keys), _armor(b"".join(kept)), fingerprint)


def _clearsigned(text: str):
    """(signed_text, signature_armor) of a cleartext-signed message."""
    head = "-----BEGIN PGP SIGNED MESSAGE-----"
    sig_head = "-----BEGIN PGP SIGNATURE-----"
    start, split = text.find(head), text.find(sig_head)
    if start < 0 or split < 0:
        return None
    lines = text[start + len(head):split].split("\n")[1:]
    while lines and lines[0].strip():               # "Hash:" armor headers
        lines.pop(0)
    lines = lines[1:]                               # the blank separator line
    if lines and lines[-1] == "":
        lines.pop()                                 # the newline before the signature
    unescaped = [l[2:] if l.startswith("- ") else l for l in lines]
    return "\n".join(unescaped), text[split:]


def _canonical_text(text: str) -> bytes:
    """Text-mode signature input: trailing whitespace off, CRLF endings."""
    return "\r\n".join(l.rstrip(" \t\r") for l in text.split("\n")).encode()


def _issuers(subpackets: bytes) -> set:
    """Issuer key IDs (type 16) and fingerprints (type 33, v4) named in a
    signature's subpackets."""
    found, pos = set(), 0
    while pos < len(subpackets):
        first = subpackets[pos]
        if first < 192:
            length, pos = first, pos + 1
        elif first < 255:
            length, pos = ((first - 192) << 8) + subpackets[pos + 1] + 192, pos + 2
        else:
            length, pos = struct.unpack(">I", subpackets[pos + 1:pos + 5])[0], pos + 5
        body = subpackets[pos:pos + length]
        pos += length
        if not body:
            continue
        kind = body[0] & 0x7F
        if kind == 16 and len(body) == 9:
            found.add(body[1:])
        elif kind == 33 and len(body) == 22 and body[1] == 4:
            found.add(body[2:])
    return found


def _openpgp_verify(key: PublicKey, text: str, message: str) -> bool:
    clear = _clearsigned(text)
    if clear is not None:
        signed_text, armor = clear
        if _canonical_text(signed_text.rstrip("\n")) != _canonical_text(
                message.replace("\r\n", "\n").rstrip("\n")):
            return False
        candidates = (signed_text.encode(),)
    else:
        armor = text
        candidates = _message_variants(message)
    sig_packets = [body for tag, body in _packets(_dearmor(armor, "SIGNATURE")) if tag == 2]
    if len(sig_packets) != 1:
        return False
    sig = sig_packets[0]
    if sig[0] != 4:
        return False
    sig_type, pub_algo, hash_algo = sig[1], sig[2], sig[3]
    if sig_type not in (0, 1) or hash_algo not in _HASHES:
        return False
    hashed_len = struct.unpack(">H", sig[4:6])[0]
    hashed = sig[6:6 + hashed_len]
    pos = 6 + hashed_len
    unhashed_len = struct.unpack(">H", sig[pos:pos + 2])[0]
    pos += 2 + unhashed_len
    left16 = sig[pos:pos + 2]
    pos += 2
    trailer = sig[:6 + hashed_len] + b"\x04\xff" + struct.pack(">I", 6 + hashed_len)
    issuers = _issuers(hashed) | _issuers(sig[6 + hashed_len + 2:6 + hashed_len + 2 + unhashed_len])
    candidates_keys = [k for k in key.keys if k.key_id in issuers or k.fingerprint in issuers]
    if not candidates_keys:
        return False                    # signed by a key this account does not have
    if pub_algo in (1, 3):
        value, pos = _mpi(sig, pos)
        material = int.from_bytes(value, "big")
        algo = "rsa"
    elif pub_algo == 22:
        r, pos = _mpi(sig, pos)
        s, pos = _mpi(sig, pos)
        if len(r) > 32 or len(s) > 32:
            return False
        material = r.rjust(32, b"\x00") + s.rjust(32, b"\x00")
        algo = "ed25519"
    elif pub_algo == 27:
        material, pos = sig[pos:pos + 64], pos + 64
        algo = "ed25519"
    else:
        return False
    if pos != len(sig):
        return False
    digest_name = _HASHES[hash_algo]
    for candidate in candidates:
        data = _canonical_text(candidate.decode()) if sig_type == 1 else candidate
        digest = hashlib.new(digest_name, data + trailer).digest()
        if digest[:2] != left16:
            continue
        for sub in candidates_keys:                 # the key the signature names
            if sub.algo != algo:
                continue
            if algo == "rsa":
                ok = rsa_verify(sub.material[0], sub.material[1], digest_name, digest, material)
            else:
                ok = ed25519_verify(sub.material[0], digest, material)
            if ok:
                return True
    return False
