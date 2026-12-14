#!/bin/bash
# Open the honeypot ports in the server's iptables (Oracle image rules), or close them.
#   sudo ./firewall.sh apply    add rules and save them
#   sudo ./firewall.sh remove   delete them again and save
#   sudo ./firewall.sh status
# Port 22 and the existing rules are never touched. Every other incoming TCP port is
# REDIRECTed to the catch-all listener (19999), which reads the original port.
# The OCI Security List must allow those ports, otherwise nothing reaches the server.
set -euo pipefail

declare -A REDIRECT=([23]=10023 [3389]=13389 [3306]=13306)   # public -> local
LOCAL_PORTS=(10023 2222 8080 13389 13306 19999)
CATCH_ALL=19999
KEEP_PORTS="22,23,2222,3306,3389,8080"     # never sent to the catch-all (22 = SSH!)
IFACE=$(ip -o route get 1.1.1.1 | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')
TAG="honeypot-orchestra"


apply() {
  for pub in "${!REDIRECT[@]}"; do
    local spec=(-p tcp --dport "$pub" -j REDIRECT --to-ports "${REDIRECT[$pub]}")
    iptables -t nat -C PREROUTING "${spec[@]}" -m comment --comment "$TAG" 2>/dev/null \
      || iptables -t nat -A PREROUTING "${spec[@]}" -m comment --comment "$TAG"
  done
  [ -n "$IFACE" ] || { echo "no default interface found" >&2; exit 1; }
  local catch=(-i "$IFACE" -p tcp -m multiport ! --dports "$KEEP_PORTS" -j REDIRECT --to-ports "$CATCH_ALL")
  iptables -t nat -C PREROUTING "${catch[@]}" -m comment --comment "$TAG" 2>/dev/null \
    || iptables -t nat -A PREROUTING "${catch[@]}" -m comment --comment "$TAG"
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
  netfilter-persistent save >/dev/null
  echo "applied"
}

remove() {
  for table in nat filter; do
    iptables -t "$table" -S | grep -- "--comment $TAG" | sed 's/^-A/-D/' | while read -r rule; do
      eval iptables -t "$table" "$rule"
    done
  done
  netfilter-persistent save >/dev/null
  echo "removed"
}

status() {
  echo "-- filter INPUT"; iptables -L INPUT -n --line-numbers
  echo "-- nat PREROUTING"; iptables -t nat -L PREROUTING -n --line-numbers
}

case "${1:-status}" in
  apply) apply ;;
  remove) remove ;;
  status) status ;;
  *) echo "usage: $0 apply|remove|status" >&2; exit 1 ;;
esac
