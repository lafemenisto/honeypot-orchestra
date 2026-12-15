#!/bin/bash
# Compile the kernel filter for syn_sensor.py: inbound IPv4 SYN (no ACK) to any port
# except SSH and the ports served by the real traps. Run as root; writes JSON to stdout.
#   sudo deploy/gen_bpf.sh > /opt/honeypot-orchestra/bpf.json
set -euo pipefail
IFACE=${1:-$(ip -o route get 1.1.1.1 | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')}
FILTER='inbound and ip and tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn
  and not dst port 22 and not dst port 23 and not dst port 2222
  and not dst port 3306 and not dst port 3389 and not dst port 8080'
tcpdump -dd -i "$IFACE" "$FILTER" \
  | sed -E 's/\{ *(0x[0-9a-f]+), *([0-9]+), *([0-9]+), *(0x[0-9a-f]+) *\},?/[\1,\2,\3,\4]/' \
  | python3 -c 'import sys,json; print(json.dumps([[int(x,0) for x in l.strip(" []\n").split(",")] for l in sys.stdin if l.strip()]))'
