#!/bin/bash
# Exploit screening pass against the lab firewall.
#
# The tool is built for a WAF that answers with 403. Against the inline IPS a
# blocked request produces no response at all, so the real block signal is a
# request that was defined but never fired. This wrapper scores exactly that,
# plus any explicit 403, and never trusts the console summary (in fuzz mode it
# counts every 4xx as prevented, including 404 for paths that do not exist).
#
#   ./screen.sh cve ../../waf-content-benchmark/nuclei-templates/http/cves/2014 out_2014
#   ./screen.sh fuzz ../../waf-content-benchmark/fuzz-owasp-top10/templates out_fuzz
set -u
MODE="$1"; TPL="$2"; OUT="$3"; shift 3
BIN=/home/user/mal/waf-content-benchmark/customizednuclei/nuclei-waf
TARGET="${TARGET:-http://192.168.8.134}"
mkdir -p "$OUT"

"$BIN" -template "$TPL" -target "$TARGET" -mode "$MODE" \
    -blocked-status 403 -exclude-blocked-status 400,404,416 \
    -trace-headers "Server:*" -inject-id \
    -output "$OUT/results.csv" -c "${CONC:-5}" -log-level warning "$@" \
    > "$OUT/console.log" 2>&1
echo "exit=$? — csv: $OUT/results.csv  console: $OUT/console.log"

python3 -I - "$OUT/results.csv" "$OUT/candidates.txt" <<'PY'
import csv, sys
rows = list(csv.DictReader(open(sys.argv[1])))
out = []
for r in rows:
    d, f, p = int(r["requests_defined"]), int(r["requests_fired"]), int(r["prevented_count"])
    blocked = (d - f) + p                 # vanished = dropped by the IPS
    if blocked:
        out.append((blocked, d, r["template_id"]))
out.sort(reverse=True)
with open(sys.argv[2], "w") as fh:
    for b, d, tid in out:
        fh.write("%s\t%d/%d blocked\n" % (tid, b, d))
print("templates with any block: %d of %d -> %s" % (len(out), len(rows), sys.argv[2]))
PY
