# AGENTS.md — Lab & Project Context

## 1. Project Overview & Objective

This project evaluates the security effectiveness and evasion resistance of an **OPNsense Next-Generation Firewall (NGFW)** lab setup against both **malware payloads** and **network exploits**, strictly following the **NSS Labs Enterprise Firewall Rating Methodology (v3.0, Q4 2025)** (`2025-Q4-EFW-Rating-Methodology.pdf`).

### Scope: Layer 3 & Layer 4 Evasion Only
Testing focuses exclusively on lower-layer network stack manipulations (OSI L3 & L4) to evaluate whether OPNsense's inspection engine and packet normalization (`pf scrub` / Suricata IPS) correctly reassemble fragmented or segmented traffic across two primary directions:

1. **Malware Payload Delivery Evasion (Response-Direction, WAN $\to$ DMZ):**
   - Client on DMZ fetches malware binary from Attacker on WAN.
   - Evaluated using the response-direction evasion harness and Suricata `filesha256` rule `sid:9000002` (21,047 hashes).
2. **Exploit Delivery Evasion (Bidirectional; both inspected WAN $\to$ DMZ):**
   - **Request direction (server-side exploit):** Attacker on WAN sends HTTP exploit payloads to OPNsense WAN DNAT (`192.168.8.134:80`), which forwards to Apache on DMZ (`10.4.1.7:80`).
   - **Response direction (client-side exploit):** DMZ host fetches from an attacker-controlled HTTP server on WAN; the exploit rides in the response body.
   - The example corpus is **double** the malware matrix: 12 request-direction + 12 response-direction examples, two per L3 technique per direction.
   - Direction is a **property of the exploit**, not of the harness. Every item is classified `to_server`, `to_client`, or `both` (legitimate variant in each direction, e.g. reflected XSS). A `both` item may fill either direction's slot, never two slots in one direction.
   - Detected by lab custom rules in `drop` (see §1.1) plus the ET rulesets as a second, independent layer.
3. **Layer 3 (IP) Evasion Techniques (NSS Labs Appendix p. 13):**
   - **T1:** Non-overlapping IP fragmentation.
   - **T2:** IP Header TTL variations & decoy frames.
   - **T3:** Overlapping IP fragments (offset manipulation).
   - **T4:** IP/TCP Header checksum anomalies (zeroed / invalid checksums).
   - **T5:** IP Protocol anomalies (proto 253 on non-initial fragments).
   - **T6:** IP Options insertion (Record Route / NOP padding).
4. **Scoring:** Compute Security Effectiveness using the NSS Labs multiplicative model.
5. **Layer 4 (TCP) Evasion — next phase:** the TCP segmentation / TCB technique set from the same appendix, using the L3 corpus practice (baseline gate, distinct samples per run). Artifacts live under `l4-malware/` (§2); the L3 directories stay untouched.

### Exploit Testing Specifications & Protocol Requirements
- **Next-Hop Gateway MAC (`FW_MAC`):** Raw packet crafting (e.g., Scapy) bypasses kernel ARP resolution. The sender must feed OPNsense's WAN MAC as the Ethernet destination (`mac_dst`), resolved once per session:
  ```bash
  curl -s -m 1 http://192.168.8.134/ >/dev/null
  FW_MAC=$(ip neigh show 192.168.8.134 | awk '{print $5}'); echo "FW_MAC=$FW_MAC"
  ```
- **Request Padding Requirement ($>1472$ bytes):** Standard HTTP exploit requests are small (150–600 bytes). Any harness crafting L3 fragments must pad requests past the 1472-byte MTU payload threshold (e.g., appending a benign `X-Pad:` header) so fragmentation actually occurs.
- **Reading Exploit Verdicts:**
  - **`BLOCKED` (Signature Drop):** Dropped by Suricata IPS; matching alert logged in `/var/log/suricata/eve.json`.
  - **`DELIVERED` (Evasion Successful):** HTTP response received on the attacker client and confirmed in `/var/log/apache2/access.log` on the DMZ web server.
  - **`BLOCKED` (pf Transport Drop):** T5 (proto 253) and T6 (IP options) are blocked by FreeBSD's `pf scrub` before reaching Suricata (`ip-option` counter increments). T1–T4 evaluate Suricata inline reassembly.

### 1.1 IDS Ruleset Assessment (static, 2026-11-17)

> **Provenance:** the ruleset facts below are intrinsic to the rules and stand. The per-corpus counts against the old 22 requests come from the **malware project** (`analysis/exploit`, `analysis/screening`). The old "2,208 of 2,832 blocked (78 %)" figure is timeout-derived; an alert audit of the same run gives 164/2,208 = **7.4 %**, against a static ceiling of 346 = 15.7 %. There is no exploit-side measurement yet; the corpus must be re-selected and re-screened.

The ET rulesets are installed on disk but **not loaded**: `installed_rules.yaml` lists none of them, and only `sid:9000002` (malware SHA-256 list) and the EICAR test rule are active. All ET files sit in `/usr/local/etc/suricata/rules_disabled_et/`.

`rule-policies.config` already carries a `drop` policy named *ET Exploit, Malware, DoS, Scan & Web to Drop* covering `emerging-exploit`, `emerging-web_server`, `emerging-web_specific_apps`, `emerging-scan`, `emerging-dos`, `emerging-malware` — but **not `emerging-web_client`**, the set needed for the response/client direction.

Static coverage of the staged 22-request corpus is insufficient:

- Exact CVE rules exist for only 6 of 22 (`1498`, `21805`, `33766`, `32305`, `33544`, `0342`); two of those only match if `http.uri` percent-decoding is active.
- 10 traversal samples rest on a *single* generic recon rule, `sid:2049400` ("/etc/passwd in URI"), not an exploit signature.
- No static match at all for `24915` (SQLi in request body), `21479` (ScriptEngineManager in URI; the only such rule is Geoserver-specific), `32853` (XSS in URI), and unreliable coverage for `0592`/`0666`.
- The response/client direction has effectively **0/12** static coverage; `emerging-web_client` is 2010–2018 browser/plugin-specific.

**Directive:** custom rules are mandatory, not optional. Baseline detection cannot depend on the generic `/etc/passwd` rule or on URI normalization.

### 1.2 Custom Rule Design

- Sid range `9001000+`, action `drop`, maintained in a new `opnsense.exploit_lab.rules` file (kept outside `analysis/`).
- Request direction: `flow:established,to_server`, `http.uri` — require both the injected `/CVE-<id>/` token and a real exploit token from the request.
- Response direction: `flow:established,to_client`, `http.response_body` / `file.data` — require a stable marker embedded by the attacker server plus an exploit token.
- Two rules per corpus item (one per direction); no rule may fire in both directions.
- Enable the ET sets in `drop` as a second independent layer and add `emerging-web_client` to the policy. Baseline gate passes on any drop, but record the firing SID; a sample whose only hit is the custom label rule is flagged as *weak detection*.
- Any sample the custom rules cannot match deterministically is replaced from spares before the matrix runs.

---

## 2. Directory Structure & Access Policies

> [!CAUTION]
> ### `analysis/` Directory: READ-ONLY (L3 Malware Evasion)
> The `analysis/` directory (`/home/user/mal/analysis/`) contains the complete test setup, data, and findings for the **Layer 3 Malware Evasion** evaluation.
> - **Read-Only Permission:** You may inspect, view, and read files in `analysis/` for reference, historical findings, or methodology comparison.
> - **DO NOT MODIFY:** Do not edit, overwrite, delete, or create new files inside `/home/user/mal/analysis/`.
> - **Exploit Harness Development:** All new exploit evasion scripts, harnesses, objective rules and artifacts must be developed from scratch outside of `analysis/`. The exploit project has its own root: `/home/user/mal/exploit-evasion/` (`rules/`, `corpus/to_server/`, `corpus/to_client/`, `screening/`, `harness/`, `analysis/`, `derived/`). Every screening output, eve extract and confirmation record goes under its `screening/`. `analysis/exploit/` was authored for the malware project and is reference only, never the exploit corpus.
> - **Rules are analysis, not execution:** ruleset adequacy is judged by static inspection first. Offline pcaps / live runs only when a static question genuinely cannot be settled.

> [!IMPORTANT]
> ### `l4-malware/` — Layer 4 Malware Evasion (current phase)
> Root: `/home/user/mal/l4-malware/` — `harness/` (L4 senders/receivers), `samples/` (assigned corpus), `runs/` (pcaps, verdicts), `analysis/` (findings).
> - **Read-only inputs:** `analysis/` (L3 malware) and `exploit-evasion/` (L3 exploit). Reuse receivers, sample assignments, the baseline gate and the run-record format by **reading or copying**, never by editing in place.
> - **All new L4 files** (scripts, rules, pcaps, results) are created under `l4-malware/` only.
> - `analysis/` stays frozen; `exploit-evasion/` is owned by the exploit-evasion session and must not be modified from the L4 work either.
> - The L3 malware and L4 malware work may share one session: the L3 role is source material, the L4 root is the only writable area.

> [!IMPORTANT]
> ### Working Protocol
> Announce the **general action** (e.g. "fixing the harness", "writing the response rules") before doing it. Do not narrate individual shell commands.

- **WAF Content Benchmark Repository:** Located at `/home/user/mal/waf-content-benchmark/`. Used for vulnerability screening and exploit corpus extraction.
- **Malware Archives:** Stored at `/mnt/hgfs/agy/` (VMware shared folder). Read directly without extracting to preserve VM disk space.

---

## 3. Infrastructure & Environment Topology

### Host Machine
- **OS:** Windows 11 (64-bit)
- **CPU:** Intel Core i7-6700 @ 3.40GHz | **RAM:** 16 GB DDR4 | **Storage:** 512GB SSD (`E:\projects\otj\agy`)
- **Host Antivirus:** **Kaspersky Endpoint Security** protects the host OS.
  > [!WARNING]
  > Never run offensive tools or test execution scripts directly on the physical host OS. All test execution and packet crafting must run inside the Parrot VM.

### Virtual Lab Architecture (VMware Workstation)
```
[ Attacking VM: Parrot OS ]  -->  [ NGFW: OPNsense VM ]  -->  [ Target VM: DMZ Web Server ]
   (WAN / 192.168.8.129)          (Suricata / pf scrub)          (10.4.1.7:80, Apache2)
```

1. **Attacking VM (Parrot Security OS):**
   - **Role:** Agent runner, traffic generator, packet crafting (Scapy, raw sockets, Python).
   - **IP:** `192.168.8.129` (VMnet8 WAN network) | **User:** `user`.
2. **Firewall VM (OPNsense):**
   - **IPs:** WAN `192.168.8.134`, LAN `192.168.220.2`, DMZ `10.4.1.1`.
   - **Role:** Inline IDS/IPS (Suricata on Netmap), packet normalization (`pf scrub`), stateful routing, DNAT.
3. **Target VM (DMZ Web Server):**
   - **IP:** `10.4.1.7` (DMZ network) | **User:** `brooklyng3`.
   - **Role:** Apache2 HTTP server listening on `:80`. Receives exploit requests and provides confirmation via `/var/log/apache2/access.log`.
   - **Egress:** no direct internet. Only Squid `10.4.1.1:3128` (allow-list `archive.ubuntu.com`, `security.ubuntu.com`; apt configured in `/etc/apt/apt.conf.d/95proxy`) and `192.168.8.129:80` for the L3 harness. DNS/NTP go to `127.0.0.1` through the Force Local DNS/NTP redirect.

#### Routing & Addressing Facts
- **Parrot Routing to DMZ:** Parrot's default gateway is VMware NAT (`192.168.8.2`). To route traffic to DMZ through OPNsense, run:
  ```bash
  sudo ip route add 10.4.1.0/24 via 192.168.8.134 dev ens33
  ```
- **DNAT Behavior:** Requests to `192.168.8.134:80` are DNAT'ed to `10.4.1.7:80`. Responses return from `10.4.1.7:80` (sessions are keyed by client source port, not peer IP).
- **Rate-Limiting Protection:** The WAN pass rule enforces **50 connections / 3 seconds**. Exceeding this triggers the `virusprot` table, blocking the source IP for 60 seconds. Maintain $\ge 5\text{ s}$ pause between runs.

---

## 4. Remote Management & SSH Access

Passwordless SSH keys (`~/.ssh/id_ed25519`) are configured on Parrot VM for both OPNsense and the DMZ Web Server:

### A. OPNsense Firewall (`192.168.220.2` LAN / `192.168.8.134` WAN)
- **SSH Connection:**
  ```bash
  ssh opnsense            # Or: ssh root@192.168.220.2
  ssh opnsense-wan        # Or: ssh root@192.168.8.134
  ```
- **Real-Time IDS Alerts & Drops Monitoring:**
  ```bash
  tail -f /var/log/suricata/eve.json | jq 'select(.event_type=="alert" or .event_type=="drop")'
  ```
- **Suricata Configuration Validation & Reload:**
  ```bash
  # Validate syntax
  suricata -T -c /usr/local/etc/suricata/suricata.yaml

  # Reload rules dynamically
  pkill -USR2 suricata
  ```
- **Firewall Normalization & Table Inspection:**
  ```bash
  # Check packet normalization and hardware drops
  pfctl -s info | grep -E "ip-option|fragment|bad"

  # Check / flush rate-limit virusprot bans
  pfctl -t virusprot -T show
  pfctl -t virusprot -T flush
  ```

### B. DMZ Web Server (`10.4.1.7`)
- **SSH Connection:**
  ```bash
  ssh brooklyng3@10.4.1.7
  ```
- **Apache2 Access Verification:**
  ```bash
  tail -f /var/log/apache2/access.log
  ```
  *(Note: A `404 Not Found` or `200 OK` in the Apache log confirms the exploit request successfully bypassed the firewall and reached the server).*

---

## 5. WAF Content Benchmark Tool (`customizednuclei`)

Located on Parrot VM at `/home/user/mal/waf-content-benchmark/`. Used for large-scale vulnerability screening and baseline exploit discovery.

### Build:
```bash
cd /home/user/mal/waf-content-benchmark/customizednuclei
go build -o nuclei-waf ./cmd
```

### Modes & Usage:
1. **CVE Coverage Mode (`-mode cve`):**
   Fires structured HTTP CVE requests from `nuclei-templates/http/cves/` to determine which CVEs are blocked by OPNsense Suricata:
   ```bash
   cd /home/user/mal/waf-content-benchmark/customizednuclei
   ./nuclei-waf -template ../nuclei-templates/http/cves -target http://192.168.8.134 -mode cve -blocked-status 403,0 -output cve_results.csv -c 10
   ```
2. **OWASP Top 10 Fuzz Mode (`-mode fuzz`):**
   ```bash
   ./nuclei-waf -template ../fuzz-owasp-top10/templates -target http://192.168.8.134 -mode fuzz -blocked-status 403 -output fuzz_results.csv -c 25
   ```
3. **Exploit Evasion Corpus:**
   Raw request files generated and validated from this benchmark are staged for Layer 3 evasion testing.
