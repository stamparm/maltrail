#!/bin/sh
# Blocks the addresses that Maltrail lists as attackers. Run it as root, every few minutes (see README.md).
#   maltrail-nftables.sh [URL]
# It has a table of its own, 'inet maltrail', and does not touch other rules.
set -eu

URL=${1:-http://127.0.0.1:8338/fail2ban}
TIMEOUT=${TIMEOUT:-1d}      # how long an address stays blocked

# When Maltrail does not answer, what is blocked stays blocked
list=$(curl -fsS --max-time 30 "$URL")

# Only addresses get into the rules, whatever the answer was
v4=$(printf '%s\n' "$list" | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' | paste -sd, -) || :
v6=$(printf '%s\n' "$list" | grep -E '^[0-9a-fA-F:.]*:[0-9a-fA-F:.]*$' | paste -sd, -) || :

{
    cat <<EOF
add table inet maltrail
add set inet maltrail attackers4 { type ipv4_addr; flags timeout; timeout $TIMEOUT; }
add set inet maltrail attackers6 { type ipv6_addr; flags timeout; timeout $TIMEOUT; }
EOF
    for hook in input forward; do
        cat <<EOF
add chain inet maltrail $hook { type filter hook $hook priority -10; policy accept; }
flush chain inet maltrail $hook
add rule inet maltrail $hook ip saddr @attackers4 counter drop
add rule inet maltrail $hook ip6 saddr @attackers6 counter drop
EOF
    done
    [ -z "$v4" ] || echo "add element inet maltrail attackers4 { $v4 }"
    [ -z "$v6" ] || echo "add element inet maltrail attackers6 { $v6 }"
} | nft -f -
