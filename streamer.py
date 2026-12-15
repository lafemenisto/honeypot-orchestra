"""Honeypot Orchestra: honeypot events -> generative audio + video -> ffmpeg -> YouTube Live.

  streamer.py                 live: honeypot on 0.0.0.0, stream to YouTube (needs YT_STREAM_KEY)
  streamer.py --test          15 s test_output.mp4 with simulated events, nothing listens
  streamer.py --test --listen same, plus the honeypot on 127.0.0.1 for local checks
"""

import argparse
import collections
import os
import queue
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from audio_engine import SR, AudioEngine
from honeypot import Event, Honeypot, make_echo, make_event, make_test_schedule
from video_engine import H, W, VideoEngine

FPS = int(os.environ.get("ORCHESTRA_FPS", "30"))
BLOCK = SR // FPS                     # samples per video frame (1470 at 30 fps)
RTMP_BASE = "rtmp://a.rtmp.youtube.com/live2/"
HERE = Path(__file__).resolve().parent
EXIT_NO_KEY = 2                       # systemd: RestartPreventExitStatus=2


def log(msg: str) -> None:
    print(f"[orchestra] {msg}", flush=True)


def load_key() -> str:
    key = os.environ.get("YT_STREAM_KEY", "").strip()
    env = HERE / ".env"
    if not key and env.is_file():
        for line in env.read_text().splitlines():
            if line.strip().startswith("YT_STREAM_KEY="):
                key = line.split("=", 1)[1].strip().strip("'\"")
    return key


def ffmpeg_cmd(audio_fifo: str, output: list[str]) -> list[str]:
    return [
        "ffmpeg", "-hide_banner", "-loglevel", "warning", "-nostats",
        # raw inputs with explicit formats: no probing, so ffmpeg opens the audio
        # FIFO right away instead of waiting for many video frames first
        "-probesize", "32", "-analyzeduration", "0",
        "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{W}x{H}", "-r", str(FPS),
        "-thread_queue_size", "64", "-i", "pipe:0",
        "-probesize", "32", "-analyzeduration", "0",
        "-f", "s16le", "-ar", str(SR), "-ac", "2",
        "-thread_queue_size", "256", "-i", audio_fifo,
        "-c:v", "libx264", "-preset", os.environ.get("ORCHESTRA_PRESET", "veryfast"),
        "-b:v", "2200k", "-maxrate", "2500k", "-bufsize", "4400k",
        "-pix_fmt", "yuv420p", "-g", str(2 * FPS), "-keyint_min", str(2 * FPS), "-sc_threshold", "0",
        "-c:a", "aac", "-b:a", "128k", "-ar", str(SR),
        *output,
    ]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--test", action="store_true", help="write a short mp4 with simulated events")
    ap.add_argument("--duration", type=float, default=15.0)
    ap.add_argument("--out", default="test_output.mp4")
    ap.add_argument("--listen", action="store_true", help="with --test: also run the honeypot on 127.0.0.1")
    ap.add_argument("--fast", action="store_true", help="with --test: do not pace to real time")
    ap.add_argument("--host", default="0.0.0.0")
    args = ap.parse_args()

    stop = threading.Event()
    failed = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())

    key = ""
    if args.test:
        output = ["-movflags", "+faststart", "-y", args.out]
    else:
        key = load_key()
        if not key:
            log("YT_STREAM_KEY is empty: put the stream key into .env first")
            return EXIT_NO_KEY
        output = ["-f", "flv", RTMP_BASE + key]

    events: "queue.Queue[Event]" = queue.Queue(maxsize=2000)
    hp = None
    if not args.test or args.listen:
        hp = Honeypot(events, host="127.0.0.1" if args.test else args.host)
        hp.start()
        hp.ready.wait(10)
        if hp.error:
            log(f"honeypot failed to start: {hp.error}")
            return 1
        log("honeypot listening")
    schedule = make_test_schedule(args.duration) if args.test else []
    test_memory: list[Event] = []

    tmp = tempfile.mkdtemp(prefix="orchestra-")
    fifo = os.path.join(tmp, "audio.pcm")
    os.mkfifo(fifo, 0o600)
    proc = subprocess.Popen(ffmpeg_cmd(fifo, output), stdin=subprocess.PIPE,
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    def pump_stderr() -> None:   # never let the stream key reach the logs
        for raw in proc.stderr:
            line = raw.decode(errors="replace").rstrip()
            print("[ffmpeg] " + (line.replace(key, "***") if key else line), file=sys.stderr, flush=True)

    vq: "queue.Queue[bytes | None]" = queue.Queue(maxsize=30)
    # audio chunks are small; a deep queue means the producer never stalls on audio
    # while ffmpeg is still busy with video (that ordering caused a deadlock)
    aq: "queue.Queue[bytes | None]" = queue.Queue(maxsize=FPS * 30)

    def write_video() -> None:
        try:
            for chunk in iter(vq.get, None):
                proc.stdin.write(chunk)
            proc.stdin.close()
        except (BrokenPipeError, OSError, ValueError):
            failed.set()
            stop.set()

    def write_audio() -> None:
        try:
            with open(fifo, "wb") as f:
                for chunk in iter(aq.get, None):
                    f.write(chunk)
        except (BrokenPipeError, OSError):
            failed.set()
            stop.set()

    threads = [threading.Thread(target=fn, daemon=True) for fn in (pump_stderr, write_video, write_audio)]
    for th in threads:
        th.start()

    def put(q: queue.Queue, item) -> bool:
        while not stop.is_set():
            try:
                q.put(item, timeout=1.0)
                return True
            except queue.Full:
                if proc.poll() is not None:
                    failed.set()
                    stop.set()
        return False

    # positive = event sound later than its picture (viewers heard it ~200 ms early)
    av_offset = float(os.environ.get("ORCHESTRA_AV_OFFSET_MS", "200")) / 1000.0
    audio = AudioEngine(BLOCK, event_delay=av_offset)
    video = VideoEngine(FPS)
    total = int(args.duration * FPS) if args.test else None
    t0 = time.monotonic()
    wall0 = time.time()
    last_stat = t0
    port_counts: collections.Counter = collections.Counter()
    frame = 0
    mode = "test" if args.test else "live"
    log(f"{mode} start: {W}x{H}@{FPS}, audio {SR} Hz stereo")

    while not stop.is_set() and (total is None or frame < total):
        offset = frame / FPS
        while schedule and schedule[0][0] <= offset:
            _, ip, port, data = schedule.pop(0)
            ev = make_echo(test_memory[-1] if test_memory else None) if port == 0 else make_event(ip, port, data)
            if ev.port:
                test_memory.append(ev)
            if args.fast:
                ev.t = wall0 + offset   # keep log timestamps in video time
            events.put_nowait(ev)
        for _ in range(50):
            try:
                ev = events.get_nowait()
            except queue.Empty:
                break
            audio.trigger(ev.port, ev.seed, ev.echo_of)
            if ev.port:
                port_counts[ev.port] += 1
            video.add_event(ev.port, ev.masked_ip, ev.seed, ev.t)

        pcm, scope = audio.render()
        img = video.render(scope, now=(wall0 + offset) if args.fast else None)
        if not (put(aq, pcm) and put(vq, img)):
            break
        frame += 1

        if proc.poll() is not None:
            failed.set()
            break
        lag = time.monotonic() - (t0 + frame / FPS)
        if not args.fast and lag < 0:
            time.sleep(-lag)
        now = time.monotonic()
        if now - last_stat >= 60:
            last_stat = now
            top = " ".join(f"{p}:{c}" for p, c in port_counts.most_common(8)) or "-"
            log(f"uptime {int(now - t0)}s, frames {frame}, signals {video.count}, lag {max(0.0, lag):.2f}s, "
                f"rejected {hp.rejected if hp else 0}, syn {hp.sensor_events if hp else 0}, last min ports {top}")
            port_counts.clear()

    for q in (aq, vq):
        try:
            q.put(None, timeout=5)
        except queue.Full:
            pass
    try:
        rc = proc.wait(timeout=60 if args.test else 10)
    except subprocess.TimeoutExpired:
        proc.kill()
        rc = -9
    shutil.rmtree(tmp, ignore_errors=True)
    elapsed = time.monotonic() - t0
    log(f"{mode} end: {frame} frames in {elapsed:.1f}s, signals {video.count}, ffmpeg rc={rc}")
    if failed.is_set() or rc != 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
