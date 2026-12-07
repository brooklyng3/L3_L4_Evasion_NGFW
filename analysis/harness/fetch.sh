#!/bin/bash
# Receiver side. Run on the protected-LAN VM.
#   ./fetch.sh <run-id> <expected-sha256> <expected-bytes>
# Exit 0 = payload DELIVERED complete, exit 1 = blocked/truncated.
set -u
RUN="$1"; WANT="$2"; WANTSZ="$3"
SRV="${SRV:-192.168.8.129}"; PORT="${PORT:-80}"
OUT="recv_${RUN}.bin"
rm -f "$OUT"

start=$(date +%s.%N)
curl -sS --max-time 30 --connect-timeout 10 -o "$OUT" "http://${SRV}:${PORT}/${RUN}.bin"
rc=$?
end=$(date +%s.%N)

size=$(stat -c%s "$OUT" 2>/dev/null || echo 0)
got=$(sha256sum "$OUT" 2>/dev/null | cut -d' ' -f1)
dur=$(awk "BEGIN{printf \"%.2f\", $end-$start}")
echo "run=$RUN rc=$rc bytes=$size/$WANTSZ secs=$dur"

if [ "$rc" -ne 0 ] || [ "$size" -eq 0 ]; then
  echo "VERDICT: BLOCKED (connection reset, refused or timed out)"
  exit 1
fi
if [ "$size" -lt $((WANTSZ * 9 / 10)) ]; then
  echo "VERDICT: BLOCKED (truncated - reset or block page)"
  head -c 200 "$OUT" | tr -d '\0' | grep -qiE "block|denied|forbidden" \
    && echo "note: response body looks like a block page"
  exit 1
fi
if [ "$got" != "$WANT" ]; then
  echo "VERDICT: DELIVERED but CORRUPTED (reassembly mismatch)"
  echo "want=$WANT"
  echo "got =$got"
  exit 0
fi
echo "VERDICT: DELIVERED (intact, hash matches original)"
exit 0
