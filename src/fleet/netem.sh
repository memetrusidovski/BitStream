#!/usr/bin/env bash
# Apply a tc netem profile to eth0 inside a container. Profiles live in
# /profiles/<name>.env (mounted) or ./profiles/<name>.env (host).
set -euo pipefail
PROFILE="${1:-clean}"
DIR="${PROFILE_DIR:-/profiles}"
[ -d "$DIR" ] || DIR="$(dirname "${BASH_SOURCE[0]}")/profiles"
FILE="$DIR/$PROFILE.env"
[ -f "$FILE" ] || { echo "no such profile: $FILE" >&2; exit 2; }
# shellcheck disable=SC1090
source "$FILE"
IFACE="${IFACE:-eth0}"
tc qdisc del dev "$IFACE" root 2>/dev/null || true
# WHY: tc shapes only what an interface sends. Received packets are redirected to
#      an ifb device, and the rate limit sits on that device.
if [ -n "${BS_DOWN_RATE:-}" ]; then
  tc qdisc del dev "$IFACE" ingress 2>/dev/null || true
  ip link add ifb0 type ifb 2>/dev/null || true
  ip link set ifb0 up
  tc qdisc add dev "$IFACE" handle ffff: ingress
  tc filter add dev "$IFACE" parent ffff: protocol all u32 match u32 0 0 action mirred egress redirect dev ifb0
  tc qdisc replace dev ifb0 root netem rate "$BS_DOWN_RATE" limit "${BS_DOWN_QUEUE_PKTS:-100}"
  echo "netem: download limited to $BS_DOWN_RATE on $IFACE"
fi
if [ "${NETEM_DELAY_MS:-0}" = 0 ] && [ "${NETEM_LOSS_PCT:-0}" = 0 ] && [ -z "${NETEM_RATE:-}" ]; then
  echo "netem: profile $PROFILE is clean, nothing applied"
  exit 0
fi
ARGS="delay ${NETEM_DELAY_MS:-0}ms ${NETEM_JITTER_MS:-0}ms loss ${NETEM_LOSS_PCT:-0}%"
[ -n "${NETEM_RATE:-}" ] && ARGS="$ARGS rate ${NETEM_RATE}"
tc qdisc add dev "$IFACE" root netem $ARGS
echo "netem: applied '$ARGS' on $IFACE"
