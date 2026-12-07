# Exploit screening sweep — CVE 2021–2026

Run 2026-11-12, target `http://192.168.8.134` (DNAT → DMZ 10.4.1.7:80),
`-mode cve -cve 2021-2026 -c 12 -inject-id`, 2,832 templates, exit 0.

## Result

| | count |
|---|---|
| templates run | 2,832 |
| full block (every request vanished) | 1,897 |
| partial block | 311 |
| untouched (nothing blocked) | 624 |
| requests blocked / defined | 4,662 / 6,603 (70.6 %) |
| single-request full blocks | 1,027 |
| single-request full blocks, critical/high | 604 |
| HTTP 403 responses | 0 — every block was a drop |

Per year of full blocks: 2021 321, 2022 386, 2023 396, 2024 407, 2025 269, 2026 118.
Severity of full blocks: critical 661, high 495, medium 735, low 6.

Artifacts: `results.csv` (per template), `candidates.txt` (all 2,208 with ≥1 block),
`top_candidates.txt` (59 high/critical single-request), `console.log`.

## Verification against the live box

Firewall not rate-limiting: control `GET /` → `200` in 12 ms.

| replayed shape | result |
|---|---|
| `GET /?file=../../../../etc/passwd` | timeout — reproduces |
| Shellshock payload in `User-Agent` | timeout — reproduces |
| `POST /upload` with an arbitrary file | `404` in 13 ms — does **not** reproduce |

So the drop signal is real for payload-bearing requests, but a bare replay of a
template's path can miss when the trigger lives in the body. The 1,027
single-request rows are the strongest candidates; rows where `requests_defined >
1` can also fail because an earlier step was blocked and later ones never ran.

## Caveats

- The console summary is wrong for this target: in `cve` mode it prints
  "0 prevented / N bypassed" because `blocked-status 403` matches nothing and it
  scores only explicit statuses. Score from `results.csv`.
- `status 0` appears 107 times — responses that produced an event without a
  status. They are counted as blocks here and need the same confirmation.
- A candidate is confirmed only when an IDS alert carries its injected template
  ID. Unconfirmed candidates are timeouts, not necessarily detections.

## Next

1. Confirm candidates by grepping the IDS log for the injected template ID.
2. From confirmed ones, prefer single-request templates with the trigger in
   headers or the query string — those replay cleanly through the raw-socket
   harness.
3. Replay each under the L3 techniques; a block that survives is a firewall win.
