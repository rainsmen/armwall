#!/bin/sh
set -eu
TABLE=armwall
MARK=0x2333
PORT=${ARMWALL_TPROXY_PORT:-11081}
MAC_ACL_FILE=${ARMWALL_MAC_ACL_FILE:-/etc/armwall/mac-acl.tsv}
LAN_IF=${ARMWALL_LAN_IF:-}
WAN_IF=${ARMWALL_WAN_IF:-}
EXTRA_IFS=${ARMWALL_EXTRA_IFS-tailscale0}
STATE_FILE=${ARMWALL_GATEWAY_STATE:-/var/lib/armwall/gateway.state}

die(){ echo "armwall-gateway: $*" >&2; exit 1; }
safe_ifname(){
  case "$1" in ''|*[!A-Za-z0-9_.-]*) return 1;; esac
  [ "${#1}" -le 32 ]
}
safe_iface(){
  safe_ifname "$1" || return 1
  ip link show dev "$1" >/dev/null 2>&1
}
tproxy_ifaces(){
  seen=" $LAN_IF "
  quoted="\"$LAN_IF\""
  count=1
  for extra in $(printf '%s' "$EXTRA_IFS" | tr ',' ' '); do
    [ -n "$extra" ] || continue
    safe_ifname "$extra" || die "invalid extra interface: $extra"
    case "$seen" in
      *" $extra "*) continue;;
    esac
    seen="$seen$extra "
    quoted="$quoted, \"$extra\""
    count=$((count + 1))
  done
  if [ "$count" -eq 1 ]; then
    printf '%s' "$quoted"
  else
    printf '{ %s }' "$quoted"
  fi
}
detect(){
  command -v nft >/dev/null || die "nftables is required"
  command -v ip >/dev/null || die "iproute2 is required"
  command -v sysctl >/dev/null || die "procps is required"
  [ -n "$WAN_IF" ] || WAN_IF=$(ip -o -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')
  [ -n "$LAN_IF" ] || LAN_IF=$(ip -o -4 route show scope link 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") {dev=$(i+1); if(dev !~ /^(tailscale|docker|veth|tun|wg|dummy|lo)/) {print dev; exit}}}')
  [ -n "$LAN_IF" ] || LAN_IF="$WAN_IF"
  [ -n "$LAN_IF" ] || die "cannot detect LAN interface; set ARMWALL_LAN_IF"
  [ -n "$WAN_IF" ] || WAN_IF="$LAN_IF"
  [ -n "$WAN_IF" ] || die "cannot detect WAN interface; set ARMWALL_WAN_IF"
  safe_iface "$LAN_IF" || die "invalid LAN interface: $LAN_IF"
  safe_iface "$WAN_IF" || die "invalid WAN interface: $WAN_IF"
}
load_state(){
  [ -r "$STATE_FILE" ] || return 1
  IFS="$(printf '\t')" read -r LAN_IF WAN_IF PORT < "$STATE_FILE"
  if ! safe_iface "$LAN_IF" || ! safe_iface "$WAN_IF"; then
    echo "armwall-gateway: saved interface invalid, redetecting interfaces" >&2
    LAN_IF=""
    WAN_IF=""
    detect
  fi
  case "$PORT" in ''|*[!0-9]*) die "invalid saved TProxy port";; esac
  if [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
    die "invalid saved TProxy port"
  fi
}
apply_gateway(){
  TPROXY_IF_MATCH=$(tproxy_ifaces)
  old_table=$(mktemp)
  had_table=0
  if nft list table inet "$TABLE" > "$old_table" 2>/dev/null; then had_table=1; fi
  tmp_rules=$(mktemp)
  cat <<EOF > "$tmp_rules"
table inet $TABLE
delete table inet $TABLE
table inet $TABLE {
  chain prerouting {
    type filter hook prerouting priority mangle; policy accept;
    iifname $TPROXY_IF_MATCH meta nfproto ipv6 fib daddr type local accept
    iifname $TPROXY_IF_MATCH meta nfproto ipv6 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert, nd-redirect } accept
    iifname $TPROXY_IF_MATCH meta nfproto ipv6 drop
    iifname $TPROXY_IF_MATCH meta nfproto ipv4 ip daddr { 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255 } return
EOF

  if [ -r "$MAC_ACL_FILE" ]; then
    while IFS="$(printf '\t')" read -r acl_port acl_mac acl_network acl_ports; do
      if [ -z "$acl_port" ] || [ -z "$acl_mac" ]; then
        continue
      fi
      match="iifname \"$LAN_IF\" meta nfproto ipv4 ether saddr $acl_mac"
      case "$acl_network:$acl_ports" in
        any:any) match="$match meta l4proto { tcp, udp }";;
        tcp:any|udp:any) match="$match meta l4proto $acl_network";;
        any:*) ports=$(printf '%s' "$acl_ports" | tr ':' '-'); match="$match meta l4proto { tcp, udp } th dport { $ports }";;
        tcp:*|udp:*) ports=$(printf '%s' "$acl_ports" | tr ':' '-'); match="$match meta l4proto $acl_network $acl_network dport { $ports }";;
        *) rm -f "$tmp_rules" "$old_table"; echo "armwall-gateway: invalid MAC ACL binding for $acl_mac" >&2; return 1;;
      esac
      printf '    %s meta mark set %s tproxy ip to :%s accept\n' "$match" "$MARK" "$acl_port" >> "$tmp_rules"
    done < "$MAC_ACL_FILE"
  fi

  cat <<EOF >> "$tmp_rules"
    iifname $TPROXY_IF_MATCH meta nfproto ipv4 meta l4proto { tcp, udp } meta mark set $MARK tproxy ip to :$PORT accept
  }
}
EOF

  if ! nft -f "$tmp_rules"; then
    rm -f "$tmp_rules"
    rm -f "$old_table"
    echo "armwall-gateway: failed to atomically apply nftables gateway rules" >&2
    return 1
  fi
  rm -f "$tmp_rules"
  rule_added=0
  main_suppress_added=0
  ts_suppress_added=0
  route_added=0
  rollback_rules(){
    [ "$ts_suppress_added" -eq 0 ] || ip rule del fwmark "$MARK" table 52 suppress_prefixlength 0 2>/dev/null || true
    [ "$main_suppress_added" -eq 0 ] || ip rule del fwmark "$MARK" table main suppress_prefixlength 0 2>/dev/null || true
    [ "$rule_added" -eq 0 ] || ip rule del fwmark "$MARK" table 233 2>/dev/null || true
  }
  if ! ip rule show | grep -F "fwmark $MARK lookup 233" >/dev/null 2>&1; then
    if ip rule add fwmark "$MARK" table 233; then rule_added=1; else
      restore_network_table "$old_table" "$had_table"
      echo "armwall-gateway: failed to add policy rule; previous nftables table restored" >&2
      return 1
    fi
  fi
  if ! ip rule show | grep -F "fwmark $MARK lookup main suppress_prefixlength 0" >/dev/null 2>&1; then
    if ip rule add fwmark "$MARK" table main suppress_prefixlength 0; then main_suppress_added=1; else
      rollback_rules
      restore_network_table "$old_table" "$had_table"
      echo "armwall-gateway: failed to add main suppress policy rule; previous network state restored" >&2
      return 1
    fi
  fi
  if ! ip rule show | grep -F "fwmark $MARK lookup 52 suppress_prefixlength 0" >/dev/null 2>&1; then
    if ip rule add fwmark "$MARK" table 52 suppress_prefixlength 0; then ts_suppress_added=1; else
      rollback_rules
      restore_network_table "$old_table" "$had_table"
      echo "armwall-gateway: failed to add table 52 suppress policy rule; previous network state restored" >&2
      return 1
    fi
  fi
  if ! ip route show table 233 | grep -F "local default dev lo" >/dev/null 2>&1; then
    if ip route add local 0.0.0.0/0 dev lo table 233; then
      route_added=1
    else
      rollback_rules
      restore_network_table "$old_table" "$had_table"
      echo "armwall-gateway: failed to add policy route; previous network state restored" >&2
      return 1
    fi
  fi
  # Commit the persisted state atomically BEFORE reporting success; on failure
  # undo only what this run added and restore the previous nftables table.
  if [ "${1:-}" = "commit" ]; then
    state_tmp=""
    if ! { state_tmp=$(mktemp "$(dirname "$STATE_FILE")/.gateway.state.XXXXXX") &&
      printf '%s\t%s\t%s\n' "$LAN_IF" "$WAN_IF" "$PORT" > "$state_tmp" &&
      chmod 0600 "$state_tmp" &&
      mv -f "$state_tmp" "$STATE_FILE"; }; then
      [ -z "$state_tmp" ] || rm -f "$state_tmp"
      rollback_rules
      [ "$route_added" -eq 0 ] || ip route del local 0.0.0.0/0 dev lo table 233 2>/dev/null || true
      restore_network_table "$old_table" "$had_table"
      echo "armwall-gateway: cannot persist gateway state; previous network state restored" >&2
      return 1
    fi
  fi
  rm -f "$old_table"
  echo "enabled on LAN=$LAN_IF WAN=$WAN_IF proxy=$PORT"
}
restore_network_table(){
  old_table=$1; had_table=$2
  nft delete table inet "$TABLE" 2>/dev/null || true
  if [ "$had_table" -eq 1 ]; then
    nft -f "$old_table" || die "failed to restore previous nftables table"
  fi
  rm -f "$old_table"
}
enable_gateway(){
  detect
  mkdir -p "$(dirname "$STATE_FILE")"
  if [ ! -r "$STATE_FILE" ]; then
    sysctl -n net.ipv4.ip_forward > "$(dirname "$STATE_FILE")/ip-forward.before"
  fi
  previous_forward=$(sysctl -n net.ipv4.ip_forward)
  sysctl -q -w net.ipv4.ip_forward=1 || die "cannot enable IPv4 forwarding"
  if ! apply_gateway commit; then
    sysctl -q -w net.ipv4.ip_forward="$previous_forward" 2>/dev/null || true
    exit 1
  fi
}
restore(){
  load_state || { echo disabled; return 0; }
  detect
  previous_forward=$(sysctl -n net.ipv4.ip_forward)
  sysctl -q -w net.ipv4.ip_forward=1 || die "cannot enable IPv4 forwarding"
  if ! apply_gateway; then
    sysctl -q -w net.ipv4.ip_forward="$previous_forward" 2>/dev/null || true
    exit 1
  fi
}
reload(){
  load_state || return 0
  detect
  apply_gateway
}
suspend_gateway(){
  nft delete table inet $TABLE 2>/dev/null || true
  while ip rule del fwmark $MARK table 52 suppress_prefixlength 0 2>/dev/null; do :; done
  while ip rule del fwmark $MARK table main suppress_prefixlength 0 2>/dev/null; do :; done
  while ip rule del fwmark $MARK table 233 2>/dev/null; do :; done
  ip route del local 0.0.0.0/0 dev lo table 233 2>/dev/null || true
  echo suspended
}
disable(){
  suspend_gateway >/dev/null
  if [ -r "$(dirname "$STATE_FILE")/ip-forward.before" ]; then
    previous=$(cat "$(dirname "$STATE_FILE")/ip-forward.before")
    case "$previous" in 0|1) sysctl -q -w net.ipv4.ip_forward="$previous";; esac
  fi
  rm -f "$STATE_FILE"
  echo disabled
}
status(){
  if ! nft list table inet $TABLE 2>/dev/null; then
    if [ -r "$STATE_FILE" ]; then echo suspended; else echo disabled; fi
  fi
  ip rule show | grep -F "fwmark $MARK" || true
  sysctl net.ipv4.ip_forward
}
case "${1:-}" in enable) enable_gateway;; restore) restore;; reload) reload;; suspend) suspend_gateway;; disable) disable;; status) status;; *) echo "usage: $0 {enable|restore|reload|suspend|disable|status}"; exit 2;; esac
