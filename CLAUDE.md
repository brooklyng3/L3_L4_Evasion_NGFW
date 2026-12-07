# CLAUDE.md

See [AGENTS.md](./AGENTS.md) for full project context and lab architecture.

## Quick Summary
- **Lab Goal:** Test OPNsense firewall against malware using Layer 3 (IP fragmentation) and Layer 4 (TCP segmentation) evasion techniques per NSS Labs EFW methodology (`2025-Q4-EFW-Rating-Methodology.pdf`). No Layer 7 evasion.
- **Attacking VM:** Parrot OS at `192.168.8.129` (user: `user`), on the firewall's WAN side.
- **Firewall:** OPNsense WAN `192.168.8.134` (not `.1` — that is the Windows host). DMZ `10.4.1.1`, victim/Web server `10.4.1.7`. Route needed: `ip route add 10.4.1.0/24 via 192.168.8.134`.
- **DNAT:** HTTP to `192.168.8.134:80` → `10.4.1.7:80`; other ports are not translated.
- **Rules:** WAN in allows only 80/443 to `10.4.1.7` (50 conn/3 s, 60 s ban). DMZ out has no direct internet: only the Squid proxy at `10.4.1.1:3128` (allow-list `archive.ubuntu.com` / `security.ubuntu.com`; apt is pointed there) and `192.168.8.129:80` for the harness. The L3 receivers still fetch the attacker directly.
- **Project roots:** L3 malware = `analysis/` (read-only), L3 exploit = `exploit-evasion/` (owned by the exploit session), L4 malware = `l4-malware/` (current phase; may read the two L3 roots, writes only inside itself).
- **Data Access:** Host folder `E:\projects\otj\agy` is mounted inside Parrot at `/mnt/hgfs/agy`. Access sample archives (`Mal1.7z`, `mal2.7z`, `Mals.7z`) directly from `/mnt/hgfs/agy`.
- **Host Safety:** Never execute tests or offensive code on the Windows host OS (Kaspersky Endpoint Security active). Run all testing inside the Parrot VM.

## Output discipline (token budget)
- Filter dumps at the source: `pfctl | grep`, `jq -c`, `head`/`limit`; use `~/bin/fwbrief` for the ruleset instead of raw `config.xml`.
- Batch independent commands into one Bash call; do not re-read files just edited.
- Delegate multi-file reading to a subagent when only the conclusion is needed.
