#!/bin/bash
# Offline end-to-end smoke test: no firewall, no second VM.
# Builds a veth pair with the client in a network namespace so frames really
# traverse an interface, then checks every technique reassembles correctly.
#   sudo ./selftest.sh
set -u
NS=evtest; VA=evtest0; VB=evtest1
SRV=10.9.9.1; CLI=10.9.9.2; PORT=8081
HERE="$(cd "$(dirname "$0")" && pwd)"
SAMPLE="$HERE/../samples_assigned/T3_R2_30647636b3bff8dc2e7ffdd191cf3b75e43b1fc3d4793b7ed5edc8a9d512b54d.bin"
WANT=$(sha256sum "$SAMPLE" | cut -d' ' -f1)

cleanup() {
  ip netns del "$NS" 2>/dev/null
  ip link del "$VA" 2>/dev/null
}
trap cleanup EXIT
cleanup

setup() {
  cleanup
  ip netns add "$NS" || exit 1
  ip link add "$VA" type veth peer name "$VB" || exit 1
  ip link set "$VB" netns "$NS"
  ip addr add "$SRV/24" dev "$VA"; ip link set "$VA" up
  ip netns exec "$NS" ip addr add "$CLI/24" dev "$VB"
  ip netns exec "$NS" ip link set "$VB" up
  ip netns exec "$NS" ip link set lo up
  CLI_MAC=$(ip netns exec "$NS" cat /sys/class/net/$VB/address)
  ip neigh flush dev "$VA"
}

fail=0
for tech in none T1 T2 T3 T4 T5 T6; do
  setup
  python3 -I -u "$HERE/evade_send.py" --iface "$VA" --gw "$CLI" --gw-mac "$CLI_MAC" --bind "$SRV" \
      --identity "$SRV:$PORT" --port "$PORT" --technique "$tech" \
      --file "$SAMPLE" >/tmp/srv_$tech.log 2>&1 &
  pid=$!
  sleep 1.5
  out=/tmp/self_$tech.bin; rm -f "$out"
  ip netns exec "$NS" curl -sS --max-time 20 -o "$out" "http://$SRV:$PORT/x.bin"
  rc=$?
  got=$(sha256sum "$out" 2>/dev/null | cut -d' ' -f1)
  if [ "$rc" -eq 0 ] && [ "$got" = "$WANT" ]; then
    echo "$tech OK"
  elif [ "$tech" = "T3" ] && [ "$rc" -eq 0 ]; then
    echo "$tech OK (delivered; corrupted by design under last-wins)"
  else
    echo "$tech FAIL rc=$rc bytes=$(stat -c%s "$out" 2>/dev/null || echo 0)"
    fail=$((fail+1)); sed -n 1,3p /tmp/srv_$tech.log
  fi
  kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
  ip netns exec "$NS" ip -4 a | grep -q "$CLI" || echo "  (ns gone)"
done
echo "$fail failures"
exit $((fail>0))
