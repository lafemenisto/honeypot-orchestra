"""Passive TCP sensor for the Honeypot Orchestra.

It accepts connections, optionally sends a harmless banner, reads at most a few
kilobytes with a short timeout and closes the connection. Nothing received is
ever executed or stored: an event keeps only a masked IP, the port, the size of
the data and a short hash.
"""

import asyncio
import hashlib
import ipaddress
import json
import os
import queue
import re
import random
import socket
import struct
import threading
from collections import deque
import time
from dataclasses import dataclass

# public port -> (local listen port, label, banner sent on connect)
# 23/3389/3306 are privileged or well-known, so iptables REDIRECTs them to high
# ports and the sensor never needs root or extra capabilities.
PORTS = {
    23: (10023, "TELNET", b"\r\nlogin: "),
    2222: (2222, "SSH-ALT", b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n"),
    8080: (8080, "PROXY", None),
    3389: (13389, "RDP", None),
    3306: (13306, "MYSQL", None),
}
# Every other TCP port (except 22) is REDIRECTed by iptables to this one listener;
# it reads the port the client was aiming at with SO_ORIGINAL_DST (no privileges).
CATCH_ALL_PORT = 19999
# Off by default: answering on every port makes the host stand out in Shodan/Censys.
# Instead the firewall silently DROPs other ports and syn_sensor.py reports the SYNs.
CATCH_ALL_ENABLED = os.environ.get("ORCHESTRA_CATCH_ALL", "0") == "1"
SENSOR_ADDR = ("127.0.0.1", 19998)     # UDP from syn_sensor.py (localhost only)
MASK_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\*\.\*$")
SO_ORIGINAL_DST = 80
HTTP_LIKE = {80, 81, 443, 3000, 5000, 8000, 8008, 8081, 8443, 8888, 9000}
HTTP_REPLY = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"

READ_LIMIT = 4096      # bytes read per connection at most
READ_TIMEOUT = 3.0     # seconds to wait for the client to say something
WRITE_TIMEOUT = 2.0
MAX_CONNECTIONS = 64   # concurrent connections; extra ones are closed at once
MAX_PER_IP = 4         # concurrent connections from one address (slow-loris guard)
PULSE_AFTER = (6.0, 9.0)   # seconds of silence (random in range) before an "echo"
MEMORY = 8                 # an echo replays one of the last real events, softly


@dataclass
class Event:
    t: float            # wall-clock time (epoch seconds)
    port: int           # public port; 0 = echo pulse (no connection)
    masked_ip: str      # e.g. "185.220.*.*"; empty for echo
    seed: int           # stable number derived from the IP (note, position)
    size: int = 0       # bytes received
    digest: str = ""    # first 8 hex chars of sha256 of the data
    echo_of: int = 0    # for echoes: the port of the remembered event (0 = none)

    @property
    def is_echo(self) -> bool:
        return self.port == 0


def mask_ip(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "*.*.*.*"
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if addr.version == 4:
        a, b, _, _ = str(addr).split(".")
        return f"{a}.{b}.*.*"
    groups = addr.exploded.split(":")
    return f"{groups[0]}:{groups[1]}:*"


def ip_seed(ip: str) -> int:
    return int.from_bytes(hashlib.sha256(ip.encode()).digest()[:8], "big")


def make_event(ip: str, port: int, data: bytes = b"") -> Event:
    # The full IP is used only here, to derive the mask and the seed, and is dropped.
    return Event(
        t=time.time(),
        port=port,
        masked_ip=mask_ip(ip),
        seed=ip_seed(ip),
        size=len(data),
        digest=hashlib.sha256(data).hexdigest()[:8] if data else "",
    )


def make_echo(memory: "Event | None" = None) -> Event:
    if memory is None:
        return Event(t=time.time(), port=0, masked_ip="", seed=random.getrandbits(48))
    return Event(t=time.time(), port=0, masked_ip="", seed=memory.seed, echo_of=memory.port)


def original_port(writer: asyncio.StreamWriter) -> int:
    """Port the client connected to before iptables REDIRECT changed it."""
    sock = writer.get_extra_info("socket")
    raw = sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
    return struct.unpack_from("!H", raw, 2)[0]


class _SensorProtocol(asyncio.DatagramProtocol):
    """Events from syn_sensor.py: {"p": port, "m": "a.b.*.*", "s": seed}. Strictly validated."""

    def __init__(self, hp: "Honeypot"):
        self.hp = hp

    def datagram_received(self, data: bytes, addr) -> None:
        if addr[0] != "127.0.0.1" or len(data) > 256:
            return
        try:
            msg = json.loads(data)
            port, masked, seed = int(msg["p"]), str(msg["m"]), int(msg["s"])
        except (ValueError, KeyError, TypeError):
            return
        if 0 < port < 65536 and MASK_RE.match(masked) and 0 <= seed < 2 ** 64:
            self.hp.sensor_events += 1
            self.hp._emit(Event(t=time.time(), port=port, masked_ip=masked, seed=seed))


class Honeypot:
    """Runs the asyncio listeners in a background thread and feeds `out` (a queue.Queue)."""

    def __init__(self, out: "queue.Queue[Event]", host: str = "0.0.0.0", pulse_after=PULSE_AFTER):
        self.out = out
        self.host = host
        self.pulse_after = pulse_after
        self.memory: deque = deque(maxlen=MEMORY)
        self.ready = threading.Event()
        self.error: Exception | None = None
        self._last = time.monotonic()
        self._active = 0
        self._per_ip: dict[str, int] = {}   # in memory only, entries vanish at 0
        self.rejected = 0                   # connections aborted by the limits
        self.sensor_events = 0              # SYNs reported by syn_sensor.py

    def start(self) -> threading.Thread:
        th = threading.Thread(target=self._run, name="honeypot", daemon=True)
        th.start()
        return th

    def _run(self) -> None:
        try:
            asyncio.run(self._main())
        except Exception as exc:  # bind failure etc.
            self.error = exc
            self.ready.set()

    async def _main(self) -> None:
        servers = []
        for public, (local, _label, _banner) in PORTS.items():
            srv = await asyncio.start_server(
                lambda r, w, p=public: self._handle(r, w, p),
                self.host, local, limit=READ_LIMIT, reuse_address=True,
            )
            servers.append(srv)
        if CATCH_ALL_ENABLED:
            servers.append(await asyncio.start_server(
                lambda r, w: self._handle(r, w, None),
                self.host, CATCH_ALL_PORT, limit=READ_LIMIT, reuse_address=True,
            ))
        loop = asyncio.get_running_loop()
        await loop.create_datagram_endpoint(lambda: _SensorProtocol(self), local_addr=SENSOR_ADDR)
        self.ready.set()
        await self._pulse_loop()

    def _emit(self, ev: Event) -> None:
        self._last = time.monotonic()
        if ev.port:
            self.memory.append(ev)
        try:
            self.out.put_nowait(ev)
        except queue.Full:
            pass

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, public: int | None) -> None:
        peer = writer.get_extra_info("peername")
        ip = peer[0] if peer else "0.0.0.0"
        if public is None:   # catch-all listener
            try:
                public = original_port(writer)
            except OSError:
                public = CATCH_ALL_PORT
        if self._active >= MAX_CONNECTIONS or self._per_ip.get(ip, 0) >= MAX_PER_IP:
            self.rejected += 1
            writer.transport.abort()
            return
        self._active += 1
        self._per_ip[ip] = self._per_ip.get(ip, 0) + 1
        data = b""
        try:
            banner = PORTS[public][2] if public in PORTS else None
            if banner:
                writer.write(banner)
                await asyncio.wait_for(writer.drain(), WRITE_TIMEOUT)
            data = await asyncio.wait_for(reader.read(READ_LIMIT), READ_TIMEOUT)
            if (public == 8080 or public in HTTP_LIKE) and data:
                writer.write(HTTP_REPLY)
                await asyncio.wait_for(writer.drain(), WRITE_TIMEOUT)
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass
        finally:
            self._active -= 1
            left = self._per_ip.get(ip, 1) - 1
            if left > 0:
                self._per_ip[ip] = left
            else:
                self._per_ip.pop(ip, None)
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), WRITE_TIMEOUT)
            except Exception:
                writer.transport.abort()
        self._emit(make_event(ip, public, data))

    async def _pulse_loop(self) -> None:
        wait = random.uniform(*self.pulse_after)
        while True:
            await asyncio.sleep(0.5)
            if time.monotonic() - self._last > wait:
                memory = random.choice(self.memory) if self.memory else None
                self._emit(make_echo(memory))
                wait = random.uniform(*self.pulse_after)


def make_test_schedule(duration: float, seed: int = 42) -> list[tuple[float, str, int, bytes]]:
    """Simulated events for --test: (offset seconds, ip, public port, data). Port 0 = echo."""
    rng = random.Random(seed)
    prefixes = [(203, 0), (198, 51), (185, 220), (45, 134), (91, 240), (80, 82), (193, 32)]
    ports = list(PORTS) + [80, 443, 5900, 6379, 445]
    out: list[tuple[float, str, int, bytes]] = []
    t = 0.8
    while t < duration - 1.5:
        a, b = rng.choice(prefixes)
        ip = f"{a}.{b}.{rng.randint(1, 254)}.{rng.randint(1, 254)}"
        out.append((t, ip, rng.choice(ports), rng.randbytes(rng.randint(0, 300))))
        t += rng.uniform(0.6, 1.8)
    # a quick burst from one network, as scanners do
    burst = duration * 0.45
    for k in range(3):
        out.append((burst + 0.18 * k, f"185.220.101.{10 + k}", ports[k], b""))
    out.append((duration * 0.8, "", 0, b""))  # one echo pulse (replays a remembered event)
    out.sort(key=lambda e: e[0])
    return out
