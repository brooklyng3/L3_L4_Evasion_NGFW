# Project index

Repository: <https://github.com/brooklyng3/L3_L4_Evasion_NGFW>

Tracked scripts and Markdown files by area (`.md`, `.py`, `.sh`):

| Area | Root | md | py | sh | Total | Missing |
|---|---|---:|---:|---:|---:|---:|
| L3 malware | `analysis/` | 13 | 27 | 22 | 62 | 0 |
| L3 exploit | `exploit-evasion/` (excluding `l4/`) | 10 | 5 | 6 | 21 | 0 |
| L4 exploit | `exploit-evasion/l4/` | 3 | 8 | 7 | 18 | 0 |
| L4 malware | `l4-malware/` | 7 | 8 | 4 | 19 | 0 |

120 files across the four areas, plus `AGENTS.md` and `CLAUDE.md` at the root (122 `.md`/`.py`/`.sh` tracked in total).

## Where the main material lives

- **L3 malware:** `analysis/` — test plans in `analysis/TEST-PLAN-L3.md` and `analysis/TEST-PLAN-EXPLOIT-L3.md`; harness in `analysis/harness/`; L3 exploit-evasion working set in `analysis/l3-exploit-evasion/`.
- **L3 exploit:** `exploit-evasion/` — `README.md`, `HANDOVER.md`, `TEST-PLAN-EXPLOIT-L4.md`; harness in `exploit-evasion/harness/`; rule generators and rulesets in `exploit-evasion/rules/`; screening results and notes in `exploit-evasion/screening/`.
- **L4 exploit:** `exploit-evasion/l4/` — `BUILD-PLAN.md`; harness in `exploit-evasion/l4/harness/` (`README.md` there); sample manifest in `exploit-evasion/l4/samples/manifest.md`; plan and results in `exploit-evasion/l4/runs/` (except pcaps, which are not tracked).
- **L4 malware:** `l4-malware/` — plans and references in `l4-malware/analysis/`; harness scripts in `l4-malware/harness/` and `l4-malware/l4harness/`; the run report is `l4-malware/runs/REPORT.md`.

## Not tracked

- Top-level sample archives: `*.7z`.
- Extracted corpora: `l4-malware/samples/{mal1,mal2,mals}/` (the 15 MB `samples/selected/` set and `samples/selection.csv` are tracked).
- Run artifacts: `l4-malware/runs/*` except `REPORT.md`; `exploit-evasion/l4/runs/`.
- `waf-content-benchmark/` (separate repo with nested git clones).
