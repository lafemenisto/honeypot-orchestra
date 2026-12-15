#!/bin/bash
# Open the honeypot ports in the server's iptables (Oracle image rules), or close them.
#   sudo ./firewall.sh apply    add rules and save them
#   sudo ./firewall.sh remove   delete them again and save
#   sudo ./firewall.sh status
# Port 22 and the existing rules are never touched. The five classic trap ports are
# open; every other incoming TCP packet is silently DROPped (no RST, no ICMP), so the
# host looks closed to scanners while syn_sensor.py hears the SYNs below the firewall.
# (CATCH_ALL=1 restores the older mode: answer on every port via the 19999 listener.)
# The OCI Security List must allow those ports, otherwise nothing reaches the server.
#
# Auto-ban (kernel only, nothing is logged): a source holding more than CONN_LIMIT
# connections to the honeypot at once is put on the xt_recent list "orch_ban" and all
# its new packets to the honeypot ports are dropped for BAN_SECONDS. SSH is never affected.
# Banned addresses live only in kernel memory: /proc/net/xt_recent/orch_ban (root).
set -euo pipefail

declare -A REDIRECT=([23]=10023 [3389]=13389 [3306]=13306)   # public -> local
CATCH_ALL_MODE=${CATCH_ALL:-0}
LOCAL_PORTS=(10023 2222 8080 13389 13306)
[ "$CATCH_ALL_MODE" = 1 ] && LOCAL_PORTS+=(19999)
CATCH_ALL=19999
KEEP_PORTS="22,23,2222,3306,3389,8080"     # never sent to the catch-all (22 = SSH!)
IFACE=$(ip -o route get 1.1.1.1 | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')
TAG="honeypot-orchestra"
CONN_LIMIT=10        # honeypot itself serves 4 per IP; 10+ at once is abuse, not a scan
BAN_SECONDS=3600
PORT_LIST=$(IFS=,; echo "${LOCAL_PORTS[*]}")


apply() {
  for pub in "${!REDIRECT[@]}"; do
    local spec=(-p tcp --dport "$pub" -j REDIRECT --to-ports "${REDIRECT[$pub]}")
    iptables -t nat -C PREROUTING "${spec[@]}" -m comment --comment "$TAG" 2>/dev/null \
      || iptables -t nat -A PREROUTING "${spec[@]}" -m comment --comment "$TAG"
  done
  [ -n "$IFACE" ] || { echo "no default interface found" >&2; exit 1; }
  if [ "$CATCH_ALL_MODE" = 1 ]; then
    local catch=(-i "$IFACE" -p tcp -m multiport ! --dports "$KEEP_PORTS" -j REDIRECT --to-ports "$CATCH_ALL")
    iptables -t nat -C PREROUTING "${catch[@]}" -m comment --comment "$TAG" 2>/dev/null \
      || iptables -t nat -A PREROUTING "${catch[@]}" -m comment --comment "$TAG"
  fi
  for p in "${LOCAL_PORTS[@]}"; do
    local spec=(-p tcp -m state --state NEW --dport "$p" -j ACCEPT)
    if ! iptables -C INPUT "${spec[@]}" -m comment --comment "$TAG" 2>/dev/null; then
      # insert just before the image's final REJECT rule
      local pos
      pos=$(iptables -L INPUT --line-numbers -n | awk '$2=="REJECT"{print $1; exit}')
      if [ -n "$pos" ]; then
        iptables -I INPUT "$pos" "${spec[@]}" -m comment --comment "$TAG"
      else
        iptables -A INPUT "${spec[@]}" -m comment --comment "$TAG"
      fi
    fi
  done
  # everything else on the public interface: drop silently, right before the image's REJECT
  if [ "$CATCH_ALL_MODE" != 1 ]; then
    local silent=(-i "$IFACE" -p tcp -j DROP)
    if ! iptables -C INPUT "${silent[@]}" -m comment --comment "$TAG" 2>/dev/null; then
      local rpos
      rpos=$(iptables -L INPUT --line-numbers -n | awk '$2=="REJECT"{print $1; exit}')
      if [ -n "$rpos" ]; then
        iptables -I INPUT "$rpos" "${silent[@]}" -m comment --comment "$TAG"
      else
        iptables -A INPUT "${silent[@]}" -m comment --comment "$TAG"
      fi
    fi
  fi
  autoban
  netfilter-persistent save >/dev/null
  echo "applied"
}

autoban() {
  iptables -N ORCH_BAN 2>/dev/null || true
  local setban=(-m recent --name orch_ban --set -m comment --comment "$TAG")
  iptables -C ORCH_BAN "${setban[@]}" 2>/dev/null || iptables -A ORCH_BAN "${setban[@]}"
  iptables -C ORCH_BAN -j DROP -m comment --comment "$TAG" 2>/dev/null \
    || iptables -A ORCH_BAN -j DROP -m comment --comment "$TAG"
  local banned=(-p tcp -m multiport --dports "$PORT_LIST" -m recent --name orch_ban --rcheck --seconds "$BAN_SECONDS" -j DROP)
  local flood=(-p tcp --syn -m multiport --dports "$PORT_LIST" -m connlimit --connlimit-above "$CONN_LIMIT" --connlimit-mask 32 -j ORCH_BAN)
  # both go in front of the honeypot ACCEPT rules: first "already banned?", then "flooding now?"
  local pos
  pos=$(iptables -S INPUT | grep -n -- "--comment $TAG" | head -1 | cut -d: -f1)
  pos=$(( ${pos:-2} - 1 ))
  iptables -C INPUT "${flood[@]}" -m comment --comment "$TAG" 2>/dev/null \
    || iptables -I INPUT "$pos" "${flood[@]}" -m comment --comment "$TAG"
  iptables -C INPUT "${banned[@]}" -m comment --comment "$TAG" 2>/dev/null \
    || iptables -I INPUT "$pos" "${banned[@]}" -m comment --comment "$TAG"
}

remove() {
  # atomic: drop every tagged rule and the ORCH_BAN chain in one iptables-restore
  iptables-save | grep -v -- "--comment $TAG" | grep -v -E '^(:ORCH_BAN |-A ORCH_BAN )' | iptables-restore
  netfilter-persistent save >/dev/null
  echo "removed"
}

status() {
  echo "-- filter INPUT"; iptables -L INPUT -n --line-numbers
  echo "-- nat PREROUTING"; iptables -t nat -L PREROUTING -n --line-numbers
  echo "-- auto-banned right now: $(wc -l < /proc/net/xt_recent/orch_ban 2>/dev/null || echo 0)"
}

case "${1:-status}" in
  apply) apply ;;
  remove) remove ;;
  status) status ;;
  *) echo "usage: $0 apply|remove|status" >&2; exit 1 ;;
esac
