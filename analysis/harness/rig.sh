#!/bin/bash
# Local loopback rig: server and tolerant receiver in two netns across a veth.
# Tests the harness scripts alone, with no firewall and no normalizer in the path.
#   sudo bash rig.sh T1
set -u
TECH=${1:-T1}
SAMPLE=${2:-/home/user/mal/analysis/samples_assigned/T4_R1_30352cfbcc257fe2f2ed508076a95f1d2dbf00d0953727e7a2a81b7d450cc1a1.bin}
SIZE=$(stat -c %s "$SAMPLE")
HASH=$(basename "$SAMPLE" | cut -d_ -f3 | sed "s/\.bin$//")
cd "$(dirname "$0")"

cleanup() {
    pkill -f "evade_send.py --iface vS" 2>/dev/null
    pkill -f "tolerant_recv.py --iface vV" 2>/dev/null
    ip netns del mzs 2>/dev/null
    ip netns del mzv 2>/dev/null
}
trap cleanup EXIT
cleanup
sleep 0.3

ip netns add mzs && ip netns add mzv || exit 1
ip link add vS type veth peer name vV || exit 1
ip link set vS netns mzs
ip link set vV netns mzv
ip -n mzs addr add 10.9.9.1/24 dev vS
ip -n mzs link set vS up
ip -n mzs link set lo up
ip -n mzv addr add 10.9.9.2/24 dev vV
ip -n mzv link set vV up
ip -n mzv link set lo up

MS=$(ip -n mzs -o link show vS | grep -o 'link/ether [0-9a-f:]*' | cut -d' ' -f2)
MV=$(ip -n mzv -o link show vV | grep -o 'link/ether [0-9a-f:]*' | cut -d' ' -f2)
ip -n mzs neigh add 10.9.9.2 lladdr "$MV" dev vS
ip -n mzv neigh add 10.9.9.1 lladdr "$MS" dev vV
echo "rig up: srv 10.9.9.1 $MS  vic 10.9.9.2 $MV  tech=$TECH size=$SIZE"

ip netns exec mzs timeout 30 tcpdump -ni vS -w /tmp/rig_s.pcap 2>/dev/null &
ip netns exec mzv timeout 30 tcpdump -ni vV -w /tmp/rig_v.pcap 2>/dev/null &
sleep 0.7
ip netns exec mzs python3 -I evade_send.py --iface vS --bind 10.9.9.1 \
    --gw 10.9.9.2 --gw-mac "$MV" --port 8080 --technique "$TECH" \
    --file "$SAMPLE" --timeout 25 > /tmp/rig_srv.log 2>&1 &
SRV=$!
sleep 1.5
ip netns exec mzv timeout 30 python3 -I tolerant_recv.py --iface vV \
    --local 10.9.9.2 --attacker 10.9.9.1 --gw 10.9.9.1 --port 8080 \
    --out /tmp/rig_recv.bin --expect "$HASH" --expect-size "$SIZE" --policy last --timeout 20
RC=$?
wait $SRV 2>/dev/null
echo "--- server log ---"; cat /tmp/rig_srv.log
echo "rcv size: $(stat -c %s /tmp/rig_recv.bin 2>/dev/null || echo none) / want $SIZE"
exit $RC
