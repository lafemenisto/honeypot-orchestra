#!/usr/bin/env python3
"""Silent SYN sensor for the Honeypot Orchestra.

The firewall DROPs every TCP port except SSH and the five classic traps, so to the
internet the host looks like an ordinary closed machine. This sensor sits below the
firewall on an AF_PACKET socket and only *listens*: it never sends a single packet back.
Each inbound SYN becomes an event (masked /16, port, seed) sent to the orchestra over
UDP on localhost. Full addresses stay in this process's memory for a few seconds, for
de-duplication only, and are never written anywhere.

Needs CAP_NET_RAW only (see deploy/honeypot-syn-sensor.service). Standard library only.
"""

import argparse
import ctypes
import hashlib
import json
import socket
import struct
import subprocess
import sys
import time

ETH_P_IP = 0x0800
PACKET_HOST = 0
SO_ATTACH_FILTER = 26
EXCLUDED = {22, 23, 2222, 3306, 3389, 8080}   # SSH + ports served by the real traps
DEDUP_SECONDS = 6.0                            # scanners retransmit an unanswered SYN
GLOBAL_RATE = 100.0                            # events per second, all sources
SOURCE_RATE = 10.0                             # events per second, one source


def default_iface() -> str:
    out = subprocess.run(["ip", "-o", "route", "get", "1.1.1.1"], capture_output=True, text=True).stdout.split()
    return out[out.index("dev") + 1]


def attach_bpf(sock: socket.socket, path: str) -> None:
    """Kernel-side filter: inbound IPv4 SYN (no ACK), not to an excluded port."""
    with open(path) as f:
        prog = json.load(f)
    blob = b"".join(struct.pack("HBBI", *ins) for ins in prog)
    buf = ctypes.create_string_buffer(blob)
    fprog = struct.pack("HL", len(prog), ctypes.addressof(buf))
    sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, fprog)
    attach_bpf.keep = buf          # the kernel copies it, but keep it alive anyway


class Bucket:
    def __init__(self, rate: float):
        self.rate, self.tokens, self.t = rate, rate, time.monotonic()

    def take(self) -> bool:
        now = time.monotonic()
        self.tokens = min(self.rate, self.tokens + (now - self.t) * self.rate)
        self.t = now
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", default=None)
    ap.add_argument("--bpf", default=None, help="JSON from deploy/gen_bpf.sh (optional, recommended)")
    ap.add_argument("--target", default="127.0.0.1:19998")
    args = ap.parse_args()
    iface = args.iface or default_iface()
    host, port = args.target.rsplit(":", 1)
    target = (host, int(port))

    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_IP))
    if args.bpf:
        attach_bpf(sock, args.bpf)
    sock.bind((iface, 0))
    out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    out.bind(("127.0.0.1", 0))     # loopback only: never a public socket, not even for sending
    print(f"[syn-sensor] listening on {iface}, bpf={'yes' if args.bpf else 'no'}, sending to {args.target}", flush=True)

    seen: dict[tuple[int, int], float] = {}
    per_source: dict[int, Bucket] = {}
    total = Bucket(GLOBAL_RATE)
    sent = dropped = 0
    last_stat = last_gc = time.monotonic()

    while True:
        frame, addr = sock.recvfrom(128)
        if addr[2] != PACKET_HOST or len(frame) < 14 + 20 + 20:
            continue
        ip = frame[14:]
        ihl = (ip[0] & 0x0F) * 4
        if ip[0] >> 4 != 4 or ip[9] != 6 or len(ip) < ihl + 14:
            continue
        tcp = ip[ihl:]
        dport = struct.unpack_from("!H", tcp, 2)[0]
        flags = tcp[13]
        if not (flags & 0x02) or (flags & 0x10) or dport in EXCLUDED:
            continue
        src = socket.inet_ntoa(ip[12:16])
        seed = int.from_bytes(hashlib.sha256(src.encode()).digest()[:8], "big")
        now = time.monotonic()
        key = (seed, dport)
        if now - seen.get(key, -1e9) < DEDUP_SECONDS:
            continue
        seen[key] = now
        bucket = per_source.setdefault(seed, Bucket(SOURCE_RATE))
        if not (bucket.take() and total.take()):
            dropped += 1
            continue
        a, b, _, _ = src.split(".")
        msg = json.dumps({"p": dport, "m": f"{a}.{b}.*.*", "s": seed}, separators=(",", ":"))
        try:
            out.sendto(msg.encode(), target)
            sent += 1
        except OSError:
            dropped += 1
        if now - last_gc > 30:
            seen = {k: v for k, v in seen.items() if now - v < DEDUP_SECONDS}
            per_source = {k: v for k, v in per_source.items() if now - v.t < 10}
            last_gc = now
        if now - last_stat > 300:
            print(f"[syn-sensor] last 5 min: sent {sent}, rate-limited {dropped}", flush=True)
            sent = dropped = 0
            last_stat = now


if __name__ == "__main__":
    sys.exit(main())
