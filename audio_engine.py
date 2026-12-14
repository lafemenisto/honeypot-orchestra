"""Procedural dark-ambient synth: a breathing drone plus a handpan-like note per honeypot event.

Pure numpy, block-based. Each render() returns one block of 16-bit stereo PCM
(interleaved, little-endian) and a mono float copy for the oscilloscope.
"""

import math

import numpy as np

SR = 44100
SCALE = [0, 1, 3, 5, 7, 8, 10]   # D Phrygian
ROOT_MIDI = 50                    # D3

# port -> timbre of a handpan-like note: a soft attack, then the fundamental with
# the octave and the compound fifth (3x), as handpans are tuned; upper partials die
# sooner. partials: (frequency multiple, level, decay factor). decay: seconds to -60 dB;
# attack: seconds (raised-cosine); oct: octave shift; pan: -1..1; gain: peak level.
TIMBRES = {
    23:   dict(attack=0.022, decay=4.5, oct=1,  pan=-0.7,  gain=0.20,
               partials=((1, 1.0, 1.0), (2, 0.40, 0.55), (3, 0.20, 0.35))),
    2222: dict(attack=0.030, decay=6.5, oct=0,  pan=-0.25, gain=0.26,
               partials=((1, 1.0, 1.0), (2, 0.50, 0.65), (3, 0.22, 0.40))),
    8080: dict(attack=0.020, decay=4.0, oct=1,  pan=0.3,   gain=0.17,
               partials=((1, 1.0, 1.0), (2, 0.32, 0.55), (3, 0.28, 0.35), (4.02, 0.06, 0.2))),
    3389: dict(attack=0.040, decay=8.0, oct=-1, pan=0.7,   gain=0.30,
               partials=((1, 1.0, 1.0), (2, 0.55, 0.70), (3, 0.15, 0.45))),
    3306: dict(attack=0.028, decay=5.5, oct=0,  pan=0.05,  gain=0.22,
               partials=((1, 1.0, 1.0), (2, 0.40, 0.60), (3, 0.30, 0.40))),
    0:    dict(attack=0.09,  decay=7.0, oct=-1, pan=0.0,  gain=0.12,                # echo, no memory yet
               partials=((1, 1.0, 1.0), (2, 0.35, 0.60), (3, 0.12, 0.40))),
}
# any other port (caught by the catch-all): a mid handpan note, panned by port number
OTHER_TIMBRE = dict(attack=0.032, decay=5.0, oct=0, pan=0.0, gain=0.20,
                    partials=((1, 1.0, 1.0), (2, 0.45, 0.60), (3, 0.18, 0.40)))
ECHO_GAIN = 0.38      # an echo replays a remembered note this much quieter...
ECHO_ATTACK = 0.07    # ...with a softer onset, like the same pan struck far away
DEFAULT_TIMBRE = OTHER_TIMBRE


def timbre_for(port: int) -> dict:
    if port in TIMBRES:
        return TIMBRES[port]
    tim = dict(OTHER_TIMBRE)
    tim["pan"] = ((port * 37) % 200) / 100.0 - 1.0       # spread unknown ports in stereo
    tim["oct"] = 1 if port % 3 == 0 else 0
    return tim


def midi_hz(m: float) -> float:
    return 440.0 * 2.0 ** ((m - 69) / 12.0)


def note_for(seed: int, octave_shift: int) -> float:
    degree = seed % len(SCALE)
    octave = (seed // len(SCALE)) % 2
    return midi_hz(ROOT_MIDI + SCALE[degree] + 12 * (octave + octave_shift))


def equal_power(pan: float) -> tuple[float, float]:
    a = (max(-1.0, min(1.0, pan)) + 1.0) * math.pi / 4.0
    return math.cos(a), math.sin(a)


class _Voice:
    __slots__ = ("partials", "decay", "attack", "gl", "gr", "start")

    def __init__(self, partials, decay, attack, gl, gr, start):
        # partials: list of (frequency Hz, level, decay seconds), levels already normalised
        self.partials, self.decay, self.attack = partials, decay, attack
        self.gl, self.gr, self.start = gl, gr, start


class _Delay:
    """Feedback delay whose length is longer than one block, so it is fully vectorised."""

    def __init__(self, samples: int, feedback: float):
        self.buf = np.zeros(samples)
        self.pos = 0
        self.fb = feedback

    def process(self, x: np.ndarray) -> np.ndarray:
        n, d = len(x), len(self.buf)
        idx = (self.pos + np.arange(n)) % d
        y = self.buf[idx].copy()
        self.buf[idx] = x + self.fb * y
        self.pos = (self.pos + n) % d
        return y


class AudioEngine:
    def __init__(self, block: int, sr: int = SR, seed: int = 1, event_delay: float = 0.0):
        assert block < int(0.4 * sr), "delay must be longer than a block"
        self.sr, self.n_block = sr, block
        self.n = 0                       # global sample counter
        # event notes start this many samples after the trigger, to line the sound up
        # with the picture as viewers see it (the drone is not shifted)
        self.event_delay = max(0, int(event_delay * sr))
        self.ar = np.arange(block)
        self.voices: list[_Voice] = []
        self.max_voices = 20
        self.tokens, self.max_tokens, self.refill = 6.0, 6.0, 4.0   # new voices per second
        rng = np.random.default_rng(seed)
        base = [(73.42, 0.998, -0.35), (73.42, 1.0035, 0.35), (110.0, 1.0012, -0.15),
                (146.83, 0.9968, 0.2), (174.61, 1.0021, 0.0)]
        self.osc = [dict(f=f * det, ph=float(rng.random()), pan=pan,
                         lfo_rate=float(rng.uniform(0.018, 0.045)), lfo_ph=float(rng.random()))
                    for f, det, pan in base]
        self.harmonics = 8
        self.bright_prev = 0.4
        self.delay_l = _Delay(int(0.43 * sr), 0.45)
        self.delay_r = _Delay(int(0.61 * sr), 0.45)

    # -- events -----------------------------------------------------------
    def trigger(self, port: int, seed: int, echo_of: int = 0) -> bool:
        if port == 0 and echo_of:
            tim = dict(timbre_for(echo_of))
            tim["gain"] *= ECHO_GAIN
            tim["attack"] = max(tim["attack"], ECHO_ATTACK)
        else:
            tim = timbre_for(port)
        if port != 0:
            if self.tokens < 1.0 or len(self.voices) >= self.max_voices:
                return False
            self.tokens -= 1.0
        pan = tim["pan"] + (((seed >> 8) % 100) / 100.0 - 0.5) * 0.3
        gain = tim["gain"] * (0.8 + 0.4 * ((seed >> 16) % 100) / 100.0)
        gl, gr = equal_power(pan)
        f = note_for(seed, tim["oct"])
        norm = 1.0 / (0.75 * sum(level for _, level, _ in tim["partials"]))
        partials = []
        for i, (mult, level, dfac) in enumerate(tim["partials"]):
            # a slight detune of the upper partials gives the slow shimmer of a real pan
            beat = 0.0 if i == 0 else (0.25 + ((seed >> (24 + 4 * i)) % 8) / 10.0)
            partials.append((f * mult + beat, level * norm, tim["decay"] * dfac))
        self.voices.append(_Voice(partials, tim["decay"], tim["attack"], gl * gain, gr * gain, self.n + self.event_delay))
        return True

    # -- synthesis --------------------------------------------------------
    def _drone(self) -> tuple[np.ndarray, np.ndarray]:
        n, sr, ar = self.n_block, self.sr, self.ar
        t0 = self.n / sr
        tb = (self.n + ar) / sr
        bright = 0.42 + 0.2 * math.sin(2 * math.pi * t0 / 53.0) + 0.08 * math.sin(2 * math.pi * t0 / 17.0)
        b = np.linspace(self.bright_prev, bright, n, endpoint=False)
        self.bright_prev = bright
        left = np.zeros(n)
        right = np.zeros(n)
        for o in self.osc:
            phase = 2 * np.pi * (o["ph"] + o["f"] * ar / sr)
            o["ph"] = (o["ph"] + o["f"] * n / sr) % 1.0
            sig = np.zeros(n)
            w = np.ones(n)
            for k in range(1, self.harmonics + 1):   # band-limited, "filtered" saw
                sig += np.sin(k * phase) * (w / k)
                w = w * b
            sig *= 0.55 + 0.45 * np.sin(2 * np.pi * (o["lfo_ph"] + o["lfo_rate"] * tb))
            gl, gr = equal_power(o["pan"])
            left += sig * gl
            right += sig * gr
        return left * 0.07, right * 0.07

    def _voices(self) -> tuple[np.ndarray, np.ndarray]:
        n, sr, ar = self.n_block, self.sr, self.ar
        left = np.zeros(n)
        right = np.zeros(n)
        alive = []
        for v in self.voices:
            t = (self.n - v.start + ar) / sr
            if t[-1] < 0:              # scheduled, not sounding yet
                alive.append(v)
                continue
            if t[0] > v.decay:
                continue
            a = np.clip(t / v.attack, 0.0, 1.0)
            attack = 0.5 - 0.5 * np.cos(np.pi * a)            # soft, rounded onset
            s = np.zeros(n)
            for freq, level, dec in v.partials:
                if t[0] < dec:
                    s += level * np.sin(2 * np.pi * freq * t) * np.exp(-t * 6.9 / dec)
            s *= attack * (t >= 0)
            left += s * v.gl
            right += s * v.gr
            alive.append(v)
        self.voices = alive
        return left, right

    def render(self) -> tuple[bytes, np.ndarray]:
        n = self.n_block
        self.tokens = min(self.max_tokens, self.tokens + self.refill * n / self.sr)
        dl, dr = self._drone()
        vl, vr = self._voices()
        el = self.delay_l.process(vl + 0.3 * dl)
        er = self.delay_r.process(vr + 0.3 * dr)
        out_l = np.tanh((dl + vl + 0.4 * el) * 1.1) * 0.92
        out_r = np.tanh((dr + vr + 0.4 * er) * 1.1) * 0.92
        pcm = np.empty((n, 2), dtype="<i2")
        pcm[:, 0] = out_l * 32767
        pcm[:, 1] = out_r * 32767
        self.n += n
        return pcm.tobytes(), (out_l + out_r) * 0.5
