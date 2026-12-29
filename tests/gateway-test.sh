#!/bin/sh
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM
mkdir -p "$TMP/bin" "$TMP/state"
cat > "$TMP/bin/ip" <<'EOF'
#!/bin/sh
printf 'ip %s\n' "$*" >> "$TEST_LOG"
case "$1:$2" in
  link:show) exit 0;;
  rule:show) printf '0: from all lookup local\n'; exit 0;;
  route:show) printf 'default via 192.0.2.1 dev wan0 table 233\n'; exit 0;;
  route:add) [ "${FAIL_ROUTE:-0}" = 0 ] || exit 1; exit 0;;
  *) exit 0;;
esac
EOF
cat > "$TMP/bin/nft" <<'EOF'
#!/bin/sh
printf 'nft %s\n' "$*" >> "$TEST_LOG"
case "$1" in
  list) [ "${2:-}" = ruleset ] && exit 0; exit 1;;
  -f) cat "$2" >> "$NFT_LOG"; [ "${FAIL_NFT:-0}" = 0 ];;
  delete) exit 0;;
  *) exit 0;;
esac
EOF
cat > "$TMP/bin/sysctl" <<'EOF'
#!/bin/sh
printf 'sysctl %s\n' "$*" >> "$TEST_LOG"
case "$1" in
  -n) printf '0\n';;
esac
exit 0
EOF
cat > "$TMP/bin/mv" <<'MVEOF'
#!/bin/sh
case "$*" in *gateway.state*) [ "${FAIL_STATE:-0}" = 0 ] || exit 1;; esac
exec /bin/mv "$@"
MVEOF
chmod +x "$TMP/bin/mv" "$TMP/bin/ip" "$TMP/bin/nft" "$TMP/bin/sysctl"
export PATH="$TMP/bin:$PATH" TEST_LOG="$TMP/log" NFT_LOG="$TMP/nft-rules"
export ARMWALL_LAN_IF=lan0 ARMWALL_WAN_IF=wan0 ARMWALL_GATEWAY_STATE="$TMP/state/gateway.state"
export ARMWALL_MAC_ACL_FILE="$TMP/missing-acl"

if FAIL_ROUTE=1 "$ROOT/gateway.sh" enable >/dev/null 2>&1; then
  echo "gateway accepted a failed policy route" >&2
  exit 1
fi
grep -F 'ip route add local 0.0.0.0/0 dev lo table 233' "$TEST_LOG" >/dev/null
grep -F 'ip rule add fwmark 0x2333 table main suppress_prefixlength 0' "$TEST_LOG" >/dev/null
grep -F 'ip rule add fwmark 0x2333 table 52 suppress_prefixlength 0' "$TEST_LOG" >/dev/null
grep -F 'ip rule del fwmark 0x2333 table 52 suppress_prefixlength 0' "$TEST_LOG" >/dev/null
grep -F 'ip rule del fwmark 0x2333 table main suppress_prefixlength 0' "$TEST_LOG" >/dev/null
grep -F 'ip rule del fwmark 0x2333 table 233' "$TEST_LOG" >/dev/null
grep -F 'nft delete table inet armwall' "$TEST_LOG" >/dev/null
grep -F 'sysctl -q -w net.ipv4.ip_forward=0' "$TEST_LOG" >/dev/null
[ ! -e "$ARMWALL_GATEWAY_STATE" ] || { echo "failed enable persisted gateway state" >&2; exit 1; }

# State persistence failure must roll the network back and never claim success.
: > "$TEST_LOG"
: > "$NFT_LOG"
if FAIL_STATE=1 "$ROOT/gateway.sh" enable > "$TMP/enable.out" 2>&1; then
  echo "gateway accepted a failed state commit" >&2
  exit 1
fi
if grep -F 'enabled on' "$TMP/enable.out" >/dev/null; then
  echo "gateway reported enabled despite a failed state commit" >&2
  exit 1
fi
grep -F 'ip route del local 0.0.0.0/0 dev lo table 233' "$TEST_LOG" >/dev/null
grep -F 'ip rule del fwmark 0x2333 table 233' "$TEST_LOG" >/dev/null
grep -F 'nft delete table inet armwall' "$TEST_LOG" >/dev/null
grep -F 'sysctl -q -w net.ipv4.ip_forward=0' "$TEST_LOG" >/dev/null
[ ! -e "$ARMWALL_GATEWAY_STATE" ] || { echo "failed state commit left a state file" >&2; exit 1; }
if ls "$TMP"/state/.gateway.state.* >/dev/null 2>&1; then echo "temp state file leaked" >&2; exit 1; fi

: > "$TEST_LOG"
: > "$NFT_LOG"
"$ROOT/gateway.sh" enable >/dev/null
grep -F 'meta nfproto ipv6 fib daddr type local accept' "$NFT_LOG" >/dev/null
grep -F 'icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert, nd-redirect } accept' "$NFT_LOG" >/dev/null
grep -F '100.64.0.0/10' "$NFT_LOG" >/dev/null
grep -F '169.254.0.0/16' "$NFT_LOG" >/dev/null
grep -F 'iifname { "lan0", "tailscale0" }' "$NFT_LOG" >/dev/null
[ ! -e "$TMP/state/nft.backup" ] || { echo "gateway wrote an unused nft.backup" >&2; exit 1; }
[ -r "$ARMWALL_GATEWAY_STATE" ]

: > "$NFT_LOG"
ARMWALL_EXTRA_IFS="" "$ROOT/gateway.sh" reload >/dev/null
grep -F 'iifname "lan0" meta nfproto ipv4' "$NFT_LOG" >/dev/null
if grep -F 'tailscale0' "$NFT_LOG" >/dev/null; then
  echo "gateway included tailscale0 when ARMWALL_EXTRA_IFS was empty" >&2
  exit 1
fi

: > "$NFT_LOG"
ARMWALL_LAN_IF=tailscale0 "$ROOT/gateway.sh" enable >/dev/null
grep -F 'iifname "tailscale0" meta nfproto ipv4' "$NFT_LOG" >/dev/null
if grep -F '{ "tailscale0", "tailscale0" }' "$NFT_LOG" >/dev/null; then
  echo "gateway produced duplicate tailscale0 interface in nft set" >&2
  exit 1
fi
printf 'gateway tests passed\n'
