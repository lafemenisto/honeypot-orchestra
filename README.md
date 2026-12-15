# Honeypot Orchestra

A 24/7 generative audiovisual livestream that is "played" by the bots scanning a server.

**▶ Watch and listen live on YouTube: https://www.youtube.com/watch?v=YES4ygvy7Fo**

[![Honeypot Orchestra](docs/screenshot.png)](https://www.youtube.com/watch?v=YES4ygvy7Fo)

The open internet is never quiet. Within minutes of a new IP going live, automated scanners
start knocking on every port. Honeypot Orchestra is a passive sensor that turns each of
those knocks into a drop on dark water and a handpan-like note over a slowly breathing
drone. The result is synthesized and encoded live and streamed to YouTube.

## How it works

```
bots ──SYN to any port──▶ syn_sensor.py ─┐ (listens below the firewall, never replies)
bots ──TCP to 5 traps───▶ honeypot.py ───┴─events─▶ audio_engine.py ──PCM──┐
                                                    video_engine.py ──RGB──┴▶ ffmpeg ──RTMP──▶ YouTube
```

The host looks like an ordinary closed machine: five classic ports answer like real (but
passive) services, and every other TCP port is silently dropped, with no RST and no ICMP.
Even the silent ports are heard, because the SYN sensor catches each attempt before the
firewall drops it. That includes half-open scans (masscan, zmap) that never finish a handshake.

- **`syn_sensor.py`** opens an `AF_PACKET` socket with a kernel BPF filter (inbound IPv4 SYN, no
  ACK, not to SSH or the trap ports). It only reads and never sends a packet to the network. It
  de-duplicates retransmitted SYNs, rate-limits per source and in total, and passes
  `{port, masked /16, seed}` to the orchestra over UDP on localhost. It runs as its own
  sandboxed service with a single privilege, `CAP_NET_RAW`.
- **`honeypot.py`** serves the five classic traps: 23, 2222, 3306, 3389 and 8080. It also takes
  the sensor's events, strictly validated and from localhost only. For each trap connection it
  sends an optional harmless banner, reads at most 4 KB within 3 s and hangs up. Nothing it
  receives is executed or stored. (An older "answer on every port" mode is still available with
  `ORCHESTRA_CATCH_ALL=1` plus `CATCH_ALL=1 deploy/firewall.sh apply`. In that mode an iptables
  catch-all sends all ports to one listener, which reads the original port with
  `SO_ORIGINAL_DST`. It is off by default, because it makes the host stand out in Shodan and
  Censys.)
  To guard against slow-loris tricks, no socket lives longer than about 7 s, and connections are
  capped at 64 at once overall and 4 at once per source IP. Extra ones are reset immediately.
  A source that holds more than 10 connections at once is auto-banned in the firewall for an
  hour (iptables `connlimit` + `recent`, kernel memory only, nothing logged), so floods die
  before they reach Python.
  The renderer never waits on the network: events cross a bounded queue, which drops them when
  full, so the stream keeps its frame rate whatever the sockets do.
  An event keeps only a masked /16 (`185.220.*.*`), the port, the data size and a short hash.
  The full IP is used once, to derive a note, and is then dropped.
- **`audio_engine.py`** is pure `numpy` synthesis, with no samples or loops:
  - A drone of five slightly detuned, band-limited saw voices with slow "breathing".
  - Each event plays a handpan-like note: a raised-cosine attack, then the fundamental, the
    octave and the compound fifth, with slightly detuned partials that shimmer. The port picks
    the timbre and the stereo position. The hashed IP picks the note in D Phrygian.
  - The mix goes through a stereo feedback delay and a `tanh` soft clipper.
  - After 6–9 s of silence, the piece softly replays one of the last real hits as an "echo".
    Echoes are never counted as hits.
- **`video_engine.py`** uses Pillow and `numpy`. Each hit drops 2–3 concentric ripples that ease
  out, thin and fade. The ripples are summed with a soft glow, blurred at quarter resolution, so
  crossing ripples flare. On top sit a small oscilloscope, a counter, the last six hits and a
  legend.
- **`streamer.py`** generates audio and video in lockstep, one audio block per video frame, and
  feeds ffmpeg through a pipe (video) and a FIFO (audio). ffmpeg encodes libx264 and AAC to FLV
  over RTMP. A per-minute stats line in the log shows which ports were hit.

On a 4-core Ampere A1 VM (Oracle Cloud free tier), 720p at 30 fps takes about 35–40% CPU.

## Try it locally (no network exposure)

Needs Python 3.11+ and ffmpeg.

```bash
python3 -m venv venv && venv/bin/pip install -r requirements.txt
venv/bin/python streamer.py --test                 # 15 s test_output.mp4 with simulated hits
venv/bin/python streamer.py --test --listen        # also listens on 127.0.0.1 for local pokes
```

## Deploy (Linux server)

**Read this before exposing anything.** The sensor is passive and runs unprivileged, but you are
inviting the whole internet to connect to your machine. Use a dedicated VM with nothing else
listening publicly, and keep SSH key-only.

1. Create a system user and put the code in `/opt/honeypot-orchestra`, owned by root and only
   readable by the service:
   ```bash
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin orchestra
   sudo mkdir -p /opt/honeypot-orchestra && sudo cp *.py requirements.txt /opt/honeypot-orchestra/
   sudo python3 -m venv /opt/honeypot-orchestra/venv
   sudo /opt/honeypot-orchestra/venv/bin/pip install -r /opt/honeypot-orchestra/requirements.txt
   sudo install -o root -g orchestra -m 0640 env.example /opt/honeypot-orchestra/.env
   sudo nano /opt/honeypot-orchestra/.env          # paste your YouTube stream key
   ```
2. Install the systemd units. Both run sandboxed: read-only system, no access to home
   directories, memory and CPU limits. The stream has no capabilities at all. The SYN sensor
   gets only `CAP_NET_RAW`.
   ```bash
   sudo deploy/gen_bpf.sh > /tmp/bpf.json      # compile the kernel filter for your interface
   sudo install -o root -g orchestra -m 0640 /tmp/bpf.json /opt/honeypot-orchestra/bpf.json
   sudo cp deploy/honeypot-orchestra.service deploy/honeypot-syn-sensor.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now honeypot-orchestra honeypot-syn-sensor
   ```
   With an empty `YT_STREAM_KEY` the stream exits with code 2 and does not restart in a loop.
3. Firewall. `deploy/firewall.sh apply` adds tagged iptables rules:
   - It redirects 23, 3389 and 3306 to high ports, so no root is needed.
   - It opens the trap ports in `INPUT`.
   - It silently drops every other TCP packet on the public interface.
   - It adds the auto-ban (`ORCH_BAN` chain, `orch_ban` list). SSH is never matched.
   - It saves the rules.

   `deploy/firewall.sh status` shows the rules and how many sources are banned right now.
   `deploy/firewall.sh remove` undoes everything it added. Check the interface and the
   `KEEP_PORTS` list first. **SSH on 22 must stay above the DROP rule, or you will lock yourself
   out.** On cloud providers, the provider's firewall must let all TCP through to the VM, so that
   the sensor can hear it (on Oracle Cloud, the VCN Security List). The host's own firewall then
   does the silent dropping.

## Settings (`.env`)

| variable | default | meaning |
|---|---|---|
| `YT_STREAM_KEY` | – | YouTube Live stream key (required for live mode) |
| `ORCHESTRA_FPS` | 30 | frame rate |
| `ORCHESTRA_PRESET` | veryfast | x264 preset (more CPU = better quality) |
| `ORCHESTRA_AV_OFFSET_MS` | 200 | delay of event sounds vs. their ripples |

## Privacy

Only masked /16 prefixes are shown. Full IPs, payloads and credentials are never written to
disk, logs or the screen. The SYN sensor holds a full address in memory for a few seconds only,
to drop retransmitted SYNs. Auto-banned addresses live in kernel memory for an hour. Note that a determined viewer can still work out the server's own
address, for example by probing candidate IPs on distinct ports and watching the log. Treat the
host as public.

## License

MIT, see [LICENSE](LICENSE).
