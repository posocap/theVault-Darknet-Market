"""Open-shape captcha: click the one shape that has a gap in its outline.

No JavaScript. The picture is an ``<input type="image">`` button, so the
browser itself submits the click position; it works in Tor Browser at the
"Safest" security level. Clicking the picture submits the form, so visitors
fill the other fields first.

No shared fingerprint: every installation gets its own look (shapes,
colours, background, size, clutter) and its own URL path and form field
names, derived from a random secret created at first start (see
``install_secret``). Any of it can be set explicitly in ``[captcha]``:

    shapes             = circle,square,triangle,hexagon   (any subset)
    colors             = gray | color
    background         = plain | noise | gradient | image
    background_image   = /path/to/picture.png              (for "image")
    background_opacity = 0.0 .. 1.0
    size               = 360x240
    clutter            = low | medium | high
    prompt             = text shown above the picture
    ttl_seconds, max_pending

Implemented properties: the answer lives only in server memory, never in
the page or a cookie; challenges are single-use and expire; the store is
bounded; the same challenge always renders the same picture (no averaging
of renderings to strip the noise).

Honest limits: a random click wins roughly 1 time in 40-80, and a
determined attacker can find the gap with image analysis. It filters casual
bots; pair it with tor's proof-of-work defense (on by default) and the
per-circuit rate limit, or replace it (see site/README.md).
"""

from __future__ import annotations

import collections
import hashlib
import hmac
import math
import random
import secrets
import struct
import threading
import time
import zlib

from . import install_secret, token
from ..web import Markup, Response, escape, text_response

SHAPES = ("circle", "square", "triangle", "hexagon")
SIZES = ((320, 220), (340, 230), (360, 240), (380, 250), (400, 260), (420, 280))
CLUTTER = {"low": (6, 8, 2, 3, 500), "medium": (9, 12, 3, 5, 900), "high": (12, 15, 5, 8, 1500)}
SLACK = 5   # pixels of tolerance around the open shape
MAX_IMAGE_BYTES = 8 << 20


from ..config import ConfigError  # noqa: E402  (config is loaded before plugins)


# ----------------------------------------------------------------- PNG in/out

def png_encode(width: int, height: int, rgb: bytearray) -> bytes:
    stride = width * 3
    raw = b"".join(b"\x00" + bytes(rgb[y * stride:(y + 1) * stride]) for y in range(height))

    def chunk(tag: bytes, data: bytes) -> bytes:
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))

    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 6))
            + chunk(b"IEND", b""))


def png_decode(data: bytes) -> tuple:
    """(width, height, rgb bytearray) of an 8-bit, non-interlaced PNG
    (grayscale, RGB, with or without alpha; alpha is composited on white)."""
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ConfigError("background_image is not a PNG file")
    pos, idat, header = 8, [], None
    while pos + 8 <= len(data):
        length, tag = struct.unpack(">I4s", data[pos:pos + 8])
        body = data[pos + 8:pos + 8 + length]
        pos += 12 + length
        if tag == b"IHDR":
            if len(body) != 13:
                raise ConfigError("background_image: malformed PNG header")
            header = struct.unpack(">IIBBBBB", body)
        elif tag == b"IDAT":
            idat.append(body)
        elif tag == b"IEND":
            break
    if header is None:
        raise ConfigError("background_image: no PNG header")
    width, height, depth, ctype, _comp, _filt, interlace = header
    channels = {0: 1, 2: 3, 4: 2, 6: 4}.get(ctype)
    if depth != 8 or channels is None or interlace != 0:
        raise ConfigError("background_image must be an 8-bit, non-interlaced grayscale or RGB "
                          "PNG (re-save it without palette or interlacing)")
    if not (0 < width <= 4096 and 0 < height <= 4096):
        raise ConfigError("background_image is too large (max 4096x4096)")
    stride = width * channels
    expected = height * (stride + 1)
    # Bounded: a tiny compressed file must not inflate into gigabytes.
    try:
        inflater = zlib.decompressobj()
        raw = inflater.decompress(b"".join(idat), expected)
    except zlib.error:
        raise ConfigError("background_image: corrupt PNG data")
    if len(raw) != expected or inflater.unconsumed_tail:
        raise ConfigError("background_image: PNG data does not match its size")
    out, prev = bytearray(width * height * 3), bytearray(stride)
    for y in range(height):
        kind, line = raw[y * (stride + 1)], bytearray(raw[y * (stride + 1) + 1:(y + 1) * (stride + 1)])
        for i in range(stride):
            a = line[i - channels] if i >= channels else 0
            b, c = prev[i], prev[i - channels] if i >= channels else 0
            if kind == 1:
                line[i] = (line[i] + a) & 255
            elif kind == 2:
                line[i] = (line[i] + b) & 255
            elif kind == 3:
                line[i] = (line[i] + (a + b) // 2) & 255
            elif kind == 4:
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                line[i] = (line[i] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
        prev = line
        for x in range(width):
            px = line[x * channels:(x + 1) * channels]
            if channels in (1, 2):
                r = g = bl = px[0]
            else:
                r, g, bl = px[0], px[1], px[2]
            alpha = px[-1] if channels in (2, 4) else 255
            o = (y * width + x) * 3
            out[o] = (r * alpha + 255 * (255 - alpha)) // 255
            out[o + 1] = (g * alpha + 255 * (255 - alpha)) // 255
            out[o + 2] = (bl * alpha + 255 * (255 - alpha)) // 255
    return width, height, out


# ---------------------------------------------------------------------- style

class Style:
    """The installation's look: explicit [captcha] options, otherwise drawn
    from the install secret (stable for this site, different per site)."""

    def __init__(self, options: dict, secret: bytes):
        rng = random.Random(int.from_bytes(
            hmac.new(secret, b"open-shape-style", hashlib.sha256).digest()[:8], "big"))

        def opt(name):
            value = str(options.get(name, "")).strip()
            return "" if value.lower() == "auto" else value

        shapes = [s.strip() for s in opt("shapes").split(",") if s.strip()]
        if shapes:
            bad = [s for s in shapes if s not in SHAPES]
            if bad:
                raise ConfigError("unknown captcha shapes: %s (choose from %s)"
                                  % (", ".join(bad), ", ".join(SHAPES)))
        else:
            shapes = rng.sample(SHAPES, rng.randint(1, len(SHAPES)))
        self.shapes = shapes
        self.colors = opt("colors") or rng.choice(("gray", "color"))
        if self.colors not in ("gray", "color"):
            raise ConfigError("captcha colors must be gray or color")
        self.background = opt("background") or rng.choice(("plain", "noise", "gradient"))
        if self.background not in ("plain", "noise", "gradient", "image"):
            raise ConfigError("captcha background must be plain, noise, gradient or image")
        try:
            self.opacity = float(opt("background_opacity") or round(rng.uniform(0.25, 0.6), 2))
        except ValueError:
            raise ConfigError("captcha background_opacity must be a number from 0 to 1")
        if not 0.0 <= self.opacity <= 1.0:
            raise ConfigError("captcha background_opacity must be from 0 to 1")
        size = opt("size")
        if size:
            try:
                w, h = (int(v) for v in size.lower().split("x"))
            except ValueError:
                raise ConfigError("captcha size must look like 360x240")
            if not (200 <= w <= 800 and 140 <= h <= 600):
                raise ConfigError("captcha size must be between 200x140 and 800x600")
            self.width, self.height = w, h
        else:
            self.width, self.height = rng.choice(SIZES)
        self.clutter = opt("clutter") or rng.choice(("low", "medium", "high"))
        if self.clutter not in CLUTTER:
            raise ConfigError("captcha clutter must be low, medium or high")
        self.base = tuple(rng.randrange(215, 250) for _ in range(3))
        self.base2 = tuple(rng.randrange(190, 245) for _ in range(3))
        self.hues = [rng.random() for _ in range(5)]
        self.image = None
        if self.background == "image":
            path = opt("background_image")
            if not path:
                raise ConfigError("captcha background = image needs background_image")
            with open(path, "rb") as fh:
                data = fh.read(MAX_IMAGE_BYTES + 1)
            if len(data) > MAX_IMAGE_BYTES:
                raise ConfigError("background_image is larger than 8 MB")
            iw, ih, pixels = png_decode(data)
            scaled = bytearray(self.width * self.height * 3)
            for y in range(self.height):
                sy = y * ih // self.height
                for x in range(self.width):
                    s = (sy * iw + x * iw // self.width) * 3
                    o = (y * self.width + x) * 3
                    scaled[o:o + 3] = pixels[s:s + 3]
            self.image = scaled
        self.prompt = opt("prompt") or rng.choice((
            "Fill in the form, then click the shape that is open (has a gap) to submit.",
            "Complete the form, then click the open shape (the one with a gap).",
            "When you are done, click the shape whose outline is broken.",
        ))


# ------------------------------------------------------------------ drawing

def layout(rng: random.Random, style: Style) -> list:
    """Non-overlapping shapes [(cx, cy, r, kind, rotation)]; index 0 is open."""
    lo, hi, _arcs, _lines, _speckle = CLUTTER[style.clutter]
    want = rng.randint(lo, hi)
    shapes = []
    for _ in range(4000):
        if len(shapes) == want:
            break
        r = rng.randint(11, 19)
        cx = rng.randint(r + 4, style.width - r - 5)
        cy = rng.randint(r + 4, style.height - r - 5)
        if all(math.hypot(cx - x, cy - y) > r + q + 8 for x, y, q, _k, _r in shapes):
            shapes.append((cx, cy, r, rng.choice(style.shapes), rng.uniform(0, math.tau)))
    return shapes


def _outline(kind: str, cx: float, cy: float, r: float, rot: float, t: float) -> tuple:
    """Point at fraction t (0..1) along the shape's outline."""
    if kind == "circle":
        a = rot + t * math.tau
        return cx + r * math.cos(a), cy + r * math.sin(a)
    sides = {"square": 4, "triangle": 3, "hexagon": 6}[kind]
    edge, f = divmod(t * sides, 1.0)
    a1 = rot + edge * math.tau / sides
    a2 = rot + (edge + 1) * math.tau / sides
    x1, y1 = cx + r * math.cos(a1), cy + r * math.sin(a1)
    x2, y2 = cx + r * math.cos(a2), cy + r * math.sin(a2)
    return x1 + (x2 - x1) * f, y1 + (y2 - y1) * f


def _color(rng: random.Random, style: Style, dark: bool = True) -> tuple:
    if style.colors == "gray":
        v = rng.randrange(15, 95) if dark else rng.randrange(60, 160)
        return (v, v, v)
    h = rng.choice(style.hues) + rng.uniform(-0.05, 0.05)
    v = rng.uniform(0.25, 0.55) if dark else rng.uniform(0.45, 0.75)
    s = rng.uniform(0.5, 0.9)
    i, f = int(h * 6) % 6, h * 6 - int(h * 6)
    p, q, t = v * (1 - s), v * (1 - s * f), v * (1 - s * (1 - f))
    r, g, b = [(v, t, p), (q, v, p), (p, v, t), (p, q, v), (t, p, v), (v, p, q)][i]
    return (int(r * 255), int(g * 255), int(b * 255))


def render(rng: random.Random, style: Style) -> tuple:
    """(png_bytes, (cx, cy, r) of the open shape). The layout is drawn from
    the generator first, so it matches layout() for the same seed."""
    shapes = layout(rng, style)
    w, h = style.width, style.height
    px = bytearray(w * h * 3)
    for y in range(h):
        for x in range(w):
            o = (y * w + x) * 3
            if style.background == "gradient":
                f = x / max(1, w - 1)
                col = [int(style.base[i] * (1 - f) + style.base2[i] * f) for i in range(3)]
            else:
                col = list(style.base)
            if style.background == "noise":
                j = rng.randrange(-25, 10)
                col = [min(255, max(0, c + j)) for c in col]
            if style.image is not None:
                col = [int(style.image[o + i] * style.opacity + col[i] * (1 - style.opacity))
                       for i in range(3)]
            px[o:o + 3] = bytes(col)

    def plot(x: float, y: float, col: tuple, width: int) -> None:
        x0, y0 = int(round(x)) - width // 2, int(round(y)) - width // 2
        for yy in range(y0, y0 + width):
            for xx in range(x0, x0 + width):
                if 0 <= xx < w and 0 <= yy < h:
                    o = (yy * w + xx) * 3
                    px[o:o + 3] = bytes(col)

    def outline(kind, cx, cy, r, rot, col, width, start=0.0, length=1.0, gap=None):
        steps = int(2 * math.pi * r * 1.6 * length) + 8
        for i in range(steps):
            t = (start + length * i / steps) % 1.0
            if gap is not None and (t - gap[0]) % 1.0 < gap[1]:
                continue
            plot(*_outline(kind, cx, cy, r, rot, t), col, width)

    for index, (cx, cy, r, kind, rot) in enumerate(shapes):
        width = rng.choice((2, 2, 3))
        col = _color(rng, style)
        gap = (rng.random(), rng.uniform(0.15, 0.24)) if index == 0 else None
        outline(kind, cx, cy, r, rot, col, width, gap=gap)
    _lo, _hi, arcs, lines, speckle = CLUTTER[style.clutter]
    for _ in range(rng.randint(arcs, arcs + 2)):      # loose partial outlines
        outline(rng.choice(style.shapes), rng.randrange(w), rng.randrange(h),
                rng.randint(14, 40), rng.uniform(0, math.tau), _color(rng, style, False), 1,
                start=rng.random(), length=rng.uniform(0.1, 0.35))
    for _ in range(lines):                              # interference lines
        x1, y1, x2, y2 = rng.randrange(w), rng.randrange(h), rng.randrange(w), rng.randrange(h)
        steps = max(abs(x2 - x1), abs(y2 - y1), 1)
        col = _color(rng, style, False)
        for s in range(steps + 1):
            plot(x1 + (x2 - x1) * s / steps, y1 + (y2 - y1) * s / steps, col, 1)
    for _ in range(speckle):                            # speckle noise
        v = rng.randrange(0, 256)
        plot(rng.randrange(w), rng.randrange(h), (v, v, v), 1)
    return png_encode(w, h, px), shapes[0][:3]


# ----------------------------------------------------------------- provider

class OpenCircleCaptcha:
    def __init__(self, options: dict, state_dir: str):
        secret = install_secret(state_dir)
        self.style = Style(options, secret)
        self.route = "/%s/" % token(secret, "open-route")
        self.id_field = token(secret, "open-id", 6)
        self.click_field = token(secret, "open-click", 6)
        self.css_class = token(secret, "open-class", 7)
        try:
            self.ttl = int(options.get("ttl_seconds", 600))
            self.max_pending = int(options.get("max_pending", 20000))
        except ValueError:
            raise ConfigError("captcha ttl_seconds and max_pending must be whole numbers")
        if not (30 <= self.ttl <= 3600 and 100 <= self.max_pending <= 1000000):
            raise ConfigError("captcha ttl_seconds must be 30-3600 and max_pending 100-1000000")
        self._pending: "collections.OrderedDict[str, tuple]" = collections.OrderedDict()
        self._lock = threading.Lock()
        # Recently drawn pictures: a reload costs nothing (drawing is the
        # expensive part, and the picture for a challenge never changes).
        self._rendered: "collections.OrderedDict[str, bytes]" = collections.OrderedDict()

    def _purge(self, now: float) -> None:
        while self._pending:
            _key, (_seed, _target, expires) = next(iter(self._pending.items()))
            if expires > now and len(self._pending) <= self.max_pending:
                break
            self._pending.popitem(last=False)

    def challenge(self) -> Markup:
        cid = secrets.token_urlsafe(18)
        seed = secrets.randbits(64)
        target = layout(random.Random(seed), self.style)[0][:3]
        with self._lock:
            now = time.monotonic()
            self._pending[cid] = (seed, target, now + self.ttl)
            self._purge(now)
        safe_id = escape(cid)
        return Markup(
            '<div class="%s">'
            '<input type="hidden" name="%s" value="%s">'
            '<p>%s</p>'
            '<input type="image" name="%s" src="%s%s.png" width="%d" height="%d" alt="%s">'
            '</div>' % (self.css_class, self.id_field, safe_id, escape(self.style.prompt),
                        self.click_field, self.route, safe_id, self.style.width,
                        self.style.height, escape(self.style.prompt)))

    def verify(self, form: dict) -> bool:
        cid = form.get(self.id_field, "")
        with self._lock:
            entry = self._pending.pop(cid, None)  # single use, solved or not
            self._rendered.pop(cid, None)
        if entry is None:
            return False
        _seed, (cx, cy, r), expires = entry
        if time.monotonic() > expires:
            return False
        try:
            x = int(form.get(self.click_field + ".x", ""))
            y = int(form.get(self.click_field + ".y", ""))
        except ValueError:
            return False
        if not (0 <= x < self.style.width and 0 <= y < self.style.height):
            return False
        return math.hypot(x - cx, y - cy) <= r + SLACK

    def _image(self, req) -> Response:
        name = req.path[len(self.route):]
        if not name.endswith(".png"):
            return text_response("404 Not Found\n", 404)
        with self._lock:
            entry = self._pending.get(name[:-4])
        if entry is None or time.monotonic() > entry[2]:
            return text_response("404 Not Found\n", 404)
        cid = name[:-4]
        with self._lock:
            png = self._rendered.get(cid)
        if png is None:
            png, _target = render(random.Random(entry[0]), self.style)
            with self._lock:
                self._rendered[cid] = png
                while len(self._rendered) > 256:
                    self._rendered.popitem(last=False)
        return Response(png, 200, "image/png")

    def routes(self) -> dict:
        return {self.route: self._image}
