"""A deliberately simple, dependency-free image captcha.

Renders five distorted characters into a grayscale PNG (pure Python: zlib +
struct). No JavaScript, no SVG, no third-party service — it works in Tor
Browser at the "Safest" security level.

Honest limits: this stops casual scripts and raises the cost of form spam.
It will not stop a determined attacker with an OCR pipeline. It exists to
demonstrate the CaptchaProvider interface; replace it for production (see
README "Customizing").

Security properties that DO matter and are implemented:
  * answers live only in server memory, never in the page or a cookie
  * challenges are single-use and expire (default 10 minutes)
  * the challenge store is bounded (oldest evicted) so it cannot exhaust memory
  * comparison is constant-time and case-insensitive
"""

from __future__ import annotations

import collections
import hmac
import random
import secrets
import struct
import threading
import time
import zlib

from . import install_secret, token
from ..web import Markup, Response, escape, text_response

# Characters chosen to avoid confusable pairs (0/O, 1/I, 2/Z, 5/S, 8/B).
ALPHABET = "ACDEFGHJKLMNPQRTUVWXY34679"

_FONT = {  # 5x7 bitmap glyphs
    "A": ".###.#...##...#######...##...##...#",
    "C": ".###.#...##....#....#....#...#.###.",
    "D": "####.#...##...##...##...##...#####.",
    "E": "######....#....####.#....#....#####",
    "F": "######....#....####.#....#....#....",
    "G": ".###.#...##....#.####...##...#.####",
    "H": "#...##...##...#######...##...##...#",
    "J": "..###...#....#....#....#.#..#..##..",
    "K": "#...##..#.#.#..##...#.#..#..#.#...#",
    "L": "#....#....#....#....#....#....#####",
    "M": "#...###.###.#.##.#.##...##...##...#",
    "N": "#...##...###..##.#.##..###...##...#",
    "P": "####.#...##...#####.#....#....#....",
    "Q": ".###.#...##...##...##.#.##..#..##.#",
    "R": "####.#...##...#####.#.#..#..#.#...#",
    "T": "#####..#....#....#....#....#....#..",
    "U": "#...##...##...##...##...##...#.###.",
    "V": "#...##...##...##...##...#.#.#...#..",
    "W": "#...##...##...##.#.##.#.##.#.#.#.#.",
    "X": "#...##...#.#.#...#...#.#.#...##...#",
    "Y": "#...##...#.#.#...#....#....#....#..",
    "3": "#####...#...#.....#.....##...#.###.",
    "4": "...#...##..#.#.#..#.#####...#....#.",
    "6": "..##..#...#....####.#...##...#.###.",
    "7": "#####....#...#...#...#....#....#...",
    "9": ".###.#...##...#.####....#...#..##..",
}

WIDTH, HEIGHT, LENGTH, SCALE = 200, 70, 5, 5


assert all(len(cells) == 35 for cells in _FONT.values()), "captcha font glyph size"
assert set(_FONT) == set(ALPHABET), "captcha font must cover the alphabet"


def render_png(text: str, rng: random.Random) -> bytes:
    pixels = bytearray(rng.randrange(215, 256) for _ in range(WIDTH * HEIGHT))

    def plot(x: int, y: int, value: int) -> None:
        if 0 <= x < WIDTH and 0 <= y < HEIGHT:
            pixels[y * WIDTH + x] = value

    for index, ch in enumerate(text):
        glyph = _FONT[ch]
        x0 = 14 + index * 36 + rng.randint(-3, 3)
        y0 = 16 + rng.randint(-7, 7)
        shear = rng.uniform(-0.35, 0.35)
        shade = rng.randrange(20, 90)
        scale = SCALE + rng.choice((-1, 0, 0, 1))
        for gy in range(7):
            for gx in range(5):
                if glyph[gy * 5 + gx] != "#":
                    continue
                for dy in range(scale):
                    for dx in range(scale):
                        y = y0 + gy * scale + dy
                        x = x0 + gx * scale + dx + int((y - y0) * shear)
                        plot(x, y, shade)
    for _ in range(4):  # interference lines
        x1, y1 = rng.randrange(WIDTH), rng.randrange(HEIGHT)
        x2, y2 = rng.randrange(WIDTH), rng.randrange(HEIGHT)
        steps = max(abs(x2 - x1), abs(y2 - y1), 1)
        shade = rng.randrange(40, 140)
        for s in range(steps + 1):
            plot(x1 + (x2 - x1) * s // steps, y1 + (y2 - y1) * s // steps, shade)
    for _ in range(450):  # speckle noise
        plot(rng.randrange(WIDTH), rng.randrange(HEIGHT), rng.randrange(0, 256))

    raw = b"".join(b"\x00" + bytes(pixels[y * WIDTH:(y + 1) * WIDTH]) for y in range(HEIGHT))

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", WIDTH, HEIGHT, 8, 0, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 6))
            + chunk(b"IEND", b""))


class SimpleImageCaptcha:
    def __init__(self, options: dict, state_dir: str):
        # Install-specific URL path and field names (no shared fingerprint).
        secret = install_secret(state_dir)
        self.route = "/%s/" % token(secret, "simple-route")
        self.id_field = token(secret, "simple-id", 6)
        self.answer_field = token(secret, "simple-answer", 6)
        self.ttl = int(options.get("ttl_seconds", 600))
        self.max_pending = int(options.get("max_pending", 20000))
        self._pending: "collections.OrderedDict[str, tuple]" = collections.OrderedDict()
        self._lock = threading.Lock()

    def _purge(self, now: float) -> None:
        while self._pending:
            key, (_answer, _seed, expires) = next(iter(self._pending.items()))
            if expires > now and len(self._pending) <= self.max_pending:
                break
            self._pending.popitem(last=False)

    def challenge(self) -> Markup:
        cid = secrets.token_urlsafe(18)
        answer = "".join(secrets.choice(ALPHABET) for _ in range(LENGTH))
        with self._lock:
            now = time.monotonic()
            self._pending[cid] = (answer, secrets.randbits(64), now + self.ttl)
            self._purge(now)
        safe_id = escape(cid)
        return Markup(
            '<div class="captcha">'
            '<img src="%s%s.png" width="%d" height="%d" alt="Type the characters shown">'
            '<input type="hidden" name="%s" value="%s">'
            '<label for="%s">Characters in the image</label>'
            '<input id="%s" name="%s" required maxlength="16" '
            'autocomplete="off" autocapitalize="characters" spellcheck="false">'
            '</div>' % (self.route, safe_id, WIDTH, HEIGHT, self.id_field, safe_id,
                        self.answer_field, self.answer_field, self.answer_field))

    def verify(self, form: dict) -> bool:
        cid = form.get(self.id_field, "")
        supplied = form.get(self.answer_field, "").strip().upper().replace(" ", "")
        with self._lock:
            entry = self._pending.pop(cid, None)  # single use, solved or not
        if entry is None:
            return False
        answer, _seed, expires = entry
        if time.monotonic() > expires:
            return False
        return hmac.compare_digest(supplied.encode(), answer.encode())

    def _image(self, req) -> Response:
        name = req.path[len(self.route):]
        if not name.endswith(".png"):
            return text_response("404 Not Found\n", 404)
        with self._lock:
            entry = self._pending.get(name[:-4])
        if entry is None or time.monotonic() > entry[2]:
            return text_response("404 Not Found\n", 404)
        answer, seed, _expires = entry
        # Same seed -> same picture on reload; a fresh seed per reload would
        # let an attacker average many renderings to remove the noise.
        return Response(render_png(answer, random.Random(seed)), 200, "image/png")

    def routes(self) -> dict:
        return {self.route: self._image}
