"""Minimal cyber-ambient visuals: drops on dark water. Every honeypot event drops
a short series of concentric waves that ease out, thin and dissolve. Waves are
added with a soft glow, so where waves of different events cross they brighten.
A small side oscilloscope and a quiet HUD sit on top."""

import math
import random
import time
from collections import deque

import numpy as np
from PIL import Image, ImageDraw, ImageFilter, ImageFont

W, H = 1280, 720
BG = (8, 9, 12)
FONT_PATHS = ["/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"]

# public port -> (label, colour)
PORT_STYLE = {
    23: ("TELNET", (86, 196, 255)),
    2222: ("SSH-ALT", (150, 124, 255)),
    8080: ("PROXY", (255, 168, 76)),
    3389: ("RDP", (72, 240, 180)),
    3306: ("MYSQL", (255, 92, 150)),
}
OTHER_COLOR = (214, 204, 172)     # every port caught by the catch-all
ECHO_COLOR = (70, 82, 108)
TEXT_DIM = (78, 86, 102)
TEXT_HI = (176, 184, 200)
SCOPE_COLOR = (172, 188, 216)
SCOPE_BOX = (W - 40 - 200, W - 40, 150, 26)   # x0, x1, centre y, half-height

GLOW_SCALE = 4        # glow is blurred at 1/4 resolution, then scaled back up
GLOW_RADIUS = 2.2     # blur radius at that reduced size (~9 px on screen)
GLOW_GAIN = 2.2       # how strong the halo is compared with the sharp line
MAX_WAVES = 90


def load_font(size: int) -> ImageFont.FreeTypeFont:
    for path in FONT_PATHS:
        try:
            return ImageFont.truetype(path, size)
        except OSError:
            pass
    return ImageFont.load_default(size=size)


def scaled(color: tuple[int, int, int], k: float) -> tuple[int, int, int]:
    k = max(0.0, min(1.0, k))
    return tuple(int(c * k) for c in color)


class _Wave:
    __slots__ = ("x", "y", "color", "start", "life", "max_r", "gain")

    def __init__(self, x, y, color, start, life, max_r, gain):
        self.x, self.y, self.color = x, y, color
        self.start, self.life, self.max_r, self.gain = start, life, max_r, gain


class VideoEngine:
    def __init__(self, fps: int = 15):
        self.fps = fps
        self.frame = 0
        self.f_small = load_font(13)
        self.f_log = load_font(15)
        self.f_count = load_font(26)
        self.bg = self._make_bg().astype(np.uint16)
        self.waves: list[_Wave] = []
        self.log: deque = deque(maxlen=6)
        self.count = 0

    @staticmethod
    def _make_bg() -> np.ndarray:
        yy, xx = np.mgrid[0:H, 0:W]
        dist = np.sqrt(((xx - W / 2) / (W / 2)) ** 2 + ((yy - H / 2) / (H / 2)) ** 2)
        vignette = np.clip(1.0 - 0.3 * dist, 0.6, 1.0)[..., None]
        bg = np.empty((H, W, 3), np.float32)
        bg[...] = BG
        return (bg * vignette).astype(np.uint8)

    # -- events -------------------------------------------------------------
    def add_event(self, port: int, masked_ip: str, seed: int, t: float) -> None:
        now = self.frame / self.fps
        rng = random.Random(seed ^ int(t * 1000))
        x = rng.uniform(60, W - 60)
        y = rng.uniform(60, H - 60)
        if port == 0:   # echo: one wide, faint, slow wave
            self.waves.append(_Wave(x, y, ECHO_COLOR, now, 9.0, rng.uniform(380, 520), 0.55))
        else:
            color = PORT_STYLE.get(port, ("OTHER", OTHER_COLOR))[1]
            max_r = rng.uniform(140, 330)
            life = rng.uniform(4.5, 6.5)
            delay = 0.0
            for i in range(rng.choice((2, 3, 3))):     # a drop gives 2-3 rings
                self.waves.append(_Wave(x, y, color, now + delay, life * (1 - 0.12 * i),
                                        max_r * (1 - 0.22 * i), 1.0 - 0.25 * i))
                delay += rng.uniform(0.12, 0.26)
            self.count += 1
            stamp = time.strftime("%H:%M:%S", time.gmtime(t))
            self.log.append((f"{stamp} | PORT {port:<5} | {masked_ip}", color))
        if len(self.waves) > MAX_WAVES:
            self.waves = self.waves[-MAX_WAVES:]

    # -- drawing ------------------------------------------------------------
    def _draw_waves(self, d: ImageDraw.ImageDraw) -> None:
        now = self.frame / self.fps
        alive = []
        for w in self.waves:
            age = now - w.start
            if age < 0:
                alive.append(w)
                continue
            p = age / w.life
            if p >= 1.0:
                continue
            alive.append(w)
            rad = w.max_r * (1.0 - (1.0 - p) ** 4)            # fast hit, long slow-down
            k = w.gain * min(1.0, age / 0.08) * (1.0 - p) ** 1.8
            width = 3 if p < 0.12 else 2 if p < 0.4 else 1     # rings thin out
            if rad < 1 or k < 0.02:
                continue
            d.ellipse((w.x - rad, w.y - rad, w.x + rad, w.y + rad), outline=scaled(w.color, k), width=width)
            if age < 0.25:                                   # the moment of impact
                s = 3 * (1 - age / 0.25) + 1
                d.ellipse((w.x - s, w.y - s, w.x + s, w.y + s), fill=scaled(w.color, k))
        self.waves = alive

    @staticmethod
    def _glow(layer: Image.Image) -> np.ndarray:
        small = layer.reduce(GLOW_SCALE).filter(ImageFilter.GaussianBlur(GLOW_RADIUS))
        return np.asarray(small.resize((W, H), Image.BILINEAR), dtype=np.uint16)

    @staticmethod
    def _draw_scope(d: ImageDraw.ImageDraw, scope: np.ndarray) -> None:
        s = scope
        half = len(s) // 2
        rising = np.nonzero((s[: half - 1] < 0) & (s[1:half] >= 0))[0]
        start = int(rising[0]) + 1 if len(rising) else 0
        win = np.convolve(s[start: start + half], np.ones(9) / 9.0, mode="same")   # calmer trace
        x0, x1, yc, amp_px = SCOPE_BOX
        n = 110
        idx = np.linspace(0, len(win) - 1, n).astype(int)
        xs = np.linspace(x0, x1, n)
        ys = yc - np.clip(win[idx] * amp_px * 1.6, -amp_px, amp_px)
        amp = float(np.abs(win).max()) if len(win) else 0.0
        d.line(list(zip(xs.tolist(), ys.tolist())), fill=scaled(SCOPE_COLOR, 0.45 + 0.4 * min(1.0, amp * 2.5)), width=1)

    def _draw_hud(self, d: ImageDraw.ImageDraw, now: float) -> None:
        label = "SIGNALS"
        count = f"{self.count:06d}"
        clock = "UTC " + time.strftime("%H:%M:%S", time.gmtime(now))
        d.text((W - 40 - d.textlength(label, font=self.f_small), 30), label, font=self.f_small, fill=TEXT_DIM)
        d.text((W - 40 - d.textlength(count, font=self.f_count), 46), count, font=self.f_count, fill=TEXT_HI)
        d.text((W - 40 - d.textlength(clock, font=self.f_small), 80), clock, font=self.f_small, fill=TEXT_DIM)
        x0, x1, yc, hh = SCOPE_BOX
        d.line((x0, yc + hh + 8, x1, yc + hh + 8), fill=(24, 27, 34), width=1)
        d.text((x1 - d.textlength("OUT", font=self.f_small), yc + hh + 12), "OUT", font=self.f_small, fill=TEXT_DIM)
        # event log, newest at the bottom
        y = H - 40 - 22 * (len(self.log) - 1)
        for i, (line, color) in enumerate(self.log):
            k = 0.45 + 0.55 * (i + 1) / len(self.log)
            d.rectangle((40, y + 5, 46, y + 11), fill=scaled(color, k))
            d.text((56, y), line, font=self.f_log, fill=scaled(TEXT_HI, k))
            y += 22
        # legend
        legend = [(f"{port:>4}", name, color) for port, (name, color) in PORT_STYLE.items()]
        legend.append(("   *", "OTHER", OTHER_COLOR))
        y = H - 40 - 20 * (len(legend) - 1)
        for port, name, color in legend:
            text = f"{port}  {name}"
            x = W - 40 - d.textlength(text, font=self.f_small)
            d.rectangle((x - 14, y + 4, x - 8, y + 10), fill=scaled(color, 0.8))
            d.text((x, y), text, font=self.f_small, fill=TEXT_DIM)
            y += 20

    def render(self, scope: np.ndarray, now: float | None = None) -> bytes:
        layer = Image.new("RGB", (W, H))
        self._draw_waves(ImageDraw.Draw(layer))
        sharp = np.asarray(layer, dtype=np.uint16)
        glow = self._glow(layer)
        # additive: overlapping halos of different waves sum up and flare
        frame = self.bg + sharp + ((glow * int(GLOW_GAIN * 256)) >> 8)
        img = Image.fromarray(np.minimum(frame, 255).astype(np.uint8))
        d = ImageDraw.Draw(img)
        self._draw_scope(d, scope)
        self._draw_hud(d, time.time() if now is None else now)
        self.frame += 1
        return img.tobytes()
