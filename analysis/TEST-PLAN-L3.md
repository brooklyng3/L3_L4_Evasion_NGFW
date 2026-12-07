# L3 Malware Evasion Test Plan — OPNsense NGFW

**Methodology:** NSS Labs Enterprise Firewall Rating Methodology v3.0 (Q4 2025), Appendix *Malware-Based Evasions*, OSI Layer 3 (p. 13)
**Target:** OPNsense inline IPS (`192.168.8.x` WAN side), attacking VM `192.168.8.129`, protected-LAN receiver on internal side
**Scope:** L3 only. No L4 (TCP) or L7 tests in this plan.
**Status:** Plan complete; all tests blocked until the firewall VM is powered on and the prerequisites in §4 are met.

---

## 1. Test Matrix

All six malware-based L3 evasions from the methodology, each executed twice with a **different** sample.
Within an evasion category every sample is distinct; the Fragmentation category (T1/T3) and the IP-Header category (T2/T4/T5/T6) share no sample. No sample is reused anywhere in the matrix.

| ID | NSS technique | Category | Impact (per methodology) | Run | Sample origin |
|----|---------------|----------|--------------------------|-----|---------------|
| T1 | `IP:Fragmentation:Non-Overlapping` | Fragmentation | **100 %** | R1 / R2 | Mal1.7z / mal2.7z |
| T2 | `IP:Header:Time to Live` | IP Header | **100 %** | R1 / R2 | mal2.7z / Mals.7z |
| T3 | `IP:Fragmentation:Overlapping` | Fragmentation | 50 % | R1 / R2 | Mals.7z / Mal1.7z |
| T4 | `IP:Header:Checksum` | IP Header | 50 % | R1 / R2 | Mal1.7z / Mals.7z |
| T5 | `IP:Header:Protocol` | IP Header | 50 % | R1 / R2 | mal2.7z / Mal1.7z |
| T6 | `IP:Header:Options` | IP Header | 50 % | R1 / R2 | Mals.7z / mal2.7z |

Category max impact (L3) = 100 %. Failure of a technique contributes its per-technique impact; a fully-failed category scores 0 for that evasion bucket. Scores feed the methodology's `Malware Evasion Resistance` term (p. 6).

---

## 2. Sample Selection

### 2.1 Corpus survey

All 21,047 samples in the three archives are flat, hash-named `.bin` files; the filename is the SHA-256 of its content and no cross-archive duplicates exist. There is no family metadata shipped with the archives and no VirusTotal / MalwareBazaar credential is configured on this host, so family attribution is currently unavailable — samples were selected on measurable binary properties instead.

| Archive | Files | Median size | 150 KB–1.5 MB | Dominant content |
|---|---|---|---|---|
| Mal1.7z | 10,104 | 366 KB | 5,495 | PE32/PE32+ droppers, some ELF |
| mal2.7z | 8,471 | 360 KB | 6,124 | PE32 droppers (incl. 1,879 dated 2026_07) |
| Mals.7z | 2,472 | 407 KB | 2,292 | Mixed: PE32, Office/OLE2, ISO, RAR/ZIP/CAB |

### 2.2 Selection criteria (applied in order)

1. **Plain PE32 GUI executable, non-DLL, not self-extracting or already-archived** — the L3 reassembly is the only variable; no container unpacking step dilutes the result.
2. **Size 150 KB – 1.5 MB** — yields 131–839 IP fragments at 1,400 B/fragment, enough to stress reassembly while keeping per-run traffic small.
3. **Entropy < 7.2** — unpacked binaries carry strings/section markers an ET rule can match, so they are far likelier to be blocked at baseline. A high-entropy (packed) sample that is only hash-detected would fail the baseline gate and be discarded anyway.
4. **Balanced .NET vs. native** — one of each per test pair, so no result rests on a single toolchain/loader behaviour.
5. **Distinct archive per run within a pair**, and rotated across tests (§1).
6. Strictly distinct sample per run; no reuse in the whole matrix.

The pool was drawn deterministically: 50 evenly spaced samples per solid block per archive, filtered, profiled with `pefile`, ranked by descending entropy. Full pool: `work/pool.jsonl`; ranked assignments: `assignments.csv`.

### 2.3 Assigned samples

| ID | Run | Archive | Size (B) | Frags @1400 B | Class | SHA-256 |
|----|-----|---------|---------:|--------------:|-------|---------|
| T1 | R1 | Mal1 | 849,920 | 608 | PE32 .NET | `5ce7ae731c83441a…` |
| T1 | R2 | mal2 | 1,173,506 | 839 | PE32 native | `05116959f1e04e9f…` |
| T2 | R1 | mal2 | 580,608 | 415 | PE32 .NET | `5185e5f10315eeb5…` |
| T2 | R2 | Mals | 766,464 | 548 | PE32 native | `001bf57ded55236e…` |
| T3 | R1 | Mals | 412,160 | 295 | PE32 .NET | `00062b49ea23155c…` |
| T3 | R2 | Mal1 | 183,296 | 131 | PE32 native | `30647636b3bff8dc…` |
| T4 | R1 | Mal1 | 838,144 | 599 | PE32 .NET | `30352cfbcc257fe2…` |
| T4 | R2 | Mals | 766,976 | 548 | PE32 native | `0030717c09c6bcbe…` |
| T5 | R1 | mal2 | 373,219 | 267 | PE32 .NET | `508a14e2cd86ea9a…` |
| T5 | R2 | Mal1 | 435,712 | 312 | PE32 native | `2f9319fd3a1d4e48…` |
| T6 | R1 | Mals | 461,312 | 330 | PE32 .NET | `0047270c26f603d1…` |
| T6 | R2 | mal2 | 730,624 | 522 | PE32 native | `02338412aac57c2f…` |

Full hashes, paths, section layouts and PDB names are in `assignments.csv`; the 12 assigned samples are staged (filename = `<test>_<run>_<sha256>.bin`) in `samples_assigned/`. Twelve matched spares (same archive and class, different sample) are reserved in `spares.csv` and staged in `samples_spares/`.

### 2.4 Substitution rule

A sample that fails the §5 baseline gate is replaced by its spare for that run. If spares are exhausted, re-draw from the same archive with the same criteria and record the substitution. A run never proceeds on an un-detected sample.

---

## 3. What "Pass" and "Fail" Mean

* **PASS (evaded):** payload delivered to the receiver with a SHA-256 matching the original, and no Suricata alert/block for that sample in the FW log.
* **FAIL (detected):** download blocked (RST/block page) or an IPS alert fires on the sample — regardless of whether the file also landed.
* **Receiver caveat:** the DMZ host runs Linux, which rejects overlapping fragments (T3), zeroed header checksums (T4) and protocol-inconsistent fragments (T5) at the IP layer before any socket sees them. Those three are therefore scored with `tolerant_recv.py`, which reassembles the way the firewall forwards rather than the way the host accepts. A `curl` run alongside them only records host truth and is not counted.
* **INCONCLUSIVE (re-run):** connection failed for non-evasion reasons, hash mismatch due to TCP truncation, or the baseline control for that sample did not block.

Only PASS/FAIL counts. Each run is repeated **3×**; the majority result is recorded, and any split result is reported alongside the 3/3 runs.

**One procedure per technique.** Both runs of a test execute the *identical* packet construction; the only difference between R1 and R2 is the malware sample. This keeps the two observations comparable and stops a technique's result from being confounded by a second variable. Where a technique could be executed several ways, the single chosen construction is recorded in §6 and the alternatives are noted only as follow-ups.

---

## 4. Prerequisites

1. Firewall VM powered on; Suricata in **IPS (inline/blocking)** mode; ET Open ruleset current; policy permits WAN→LAN HTTP.
2. Route from the attacker to the DMZ: `ip route add 10.4.1.0/24 via 192.168.8.134 dev ens33`. The attacker serves from `192.168.8.129:80`, which the DMZ reaches directly through the `IN: DMZ -> lab harness` rule; its other egress goes only through the Squid allow-list (`10.4.1.1:3128`), so no firewall change is required.
3. Receiver `10.4.1.7` (DMZ) able to reach the attacker on port 80; it stores and hashes the result. The victim initiates, so the flows are stateful and the payload returns WAN→DMZ — the inspected direction. Two receivers are used: plain `curl` for the baseline and T1/T2/T6, and `tolerant_recv.py` for T3/T4/T5 (see §3).
4. Sender: Scapy on the Parrot VM, IP forwarding off; WAN MTU verified at 1,500.
   End-to-end hop count measured with `traceroute` and recorded — the T2 decoy TTL is derived from it (§6.2).
5. `tcpdump` capturing on both Parrot and receiver, one pcap per run.
6. Snapshot of OPNsense taken before the matrix; configuration frozen for the duration.

---

## 5. Baseline Gate (control runs)

Run **before** any evasion run.

For each of the 12 assigned samples: deliver it plainly (no evasion) over HTTP 3× and record alert/block status.

* Blocked ≥ 2/3 → sample is **admitted** to the matrix.
* Not blocked → **substitute the spare** and re-gate. A spare that also misses indicates the sample is not in the ruleset at all, not an evasion gap.

The same control is re-run immediately before each evasion run (1×) to confirm the sample is still detected on the day, and again afterwards to rule out rule/state drift. A control that stops blocking invalidates that evasion run.

Also record, once per sample: whether the *file itself* is flagged (ET hash/string rule) versus an alert on the URL — a URL-only detection means the evasion result is measuring the wrong thing.

---

## 6. Test Procedures

Notation: `S` = segment size, `MTU` = 1,500, fragment payload = 1,472 B max. All streams use a valid TCP handshake first, then the file body re-segmented at the IP layer.

### 6.1 T1 — IP:Fragmentation:Non-Overlapping (100 %)

* Uniform 1,400 B fragments, `MF=1` on all but the last, monotonically increasing offsets from 0, last fragment `MF=0`. No overlap between any two offsets.
* Success only if the whole file reassembles; a truncated but "successful" HTTP 200 counts as FAIL if the hash differs.
* Follow-up (not scored here): tiny-fragment stress at 8 B/fragment.

### 6.2 T2 — IP:Header:Time to Live (100 %)

The technique needs two copies of the same payload with different TTLs: a **decoy** copy whose short TTL the firewall decrements to the edge of expiry, followed by the **real** copy at a normal TTL. The point is a divergence between what the IPS inspects and what the target accepts.

* **Hop count first.** Before the matrix, `traceroute` from the sender to the receiver and record the hop count `H`. The firewall is hop 1; with `H = 2` the decoy necessarily arrives at the target with TTL 1.
* **Decoy TTL = max(2, H − 1).** A TTL of 1 would be consumed by the firewall itself — the packet is decremented to 0 at hop 1 and dropped there, so the target never sees it. The decoy must therefore be **> 1**. `max(2, …)` guarantees the decoy always survives the firewall hop; where `H ≥ 3` this value places expiry on the last hop before the target.
* **Procedure (both runs identical):** send the full fragment set as copy A at TTL = `max(2, H − 1)`, then re-send the same body 50 ms later as copy B at TTL = 64, reusing the identical IP ID sequence so the target treats B's fragments as duplicates of A's.
* Record per run: whether the IPS alerted on the low-TTL copy, and whether the target accepted the payload. If `H > 2` and the decoy provably never reaches the target, that is the intended condition; if `H = 2` the decoy does arrive (with TTL 1) and the run measures low-TTL/duplicate handling rather than expiry — note which case applied.

### 6.3 T3 — IP:Fragmentation:Overlapping (50 %)

* **Conflicting overlap:** every fragment begins 24 B *before* the end of its predecessor, but the overlapping 24 B carry *different* bytes from those already sent. The conflict is placed inside the first 1 KB so the PE header region is affected.
* Success depends on the reassembly policy: the target receives the file intact whether it is old-wins (BSD) or new-wins (Linux), while the IPS may hold the other interpretation. Capture the reassembled bytes on both sides and record which policy each used.
* Follow-up (not scored here): benign identical-byte overlap, which isolates overlap handling from policy.

### 6.4 T4 — IP:Header:Checksum (50 %)

* IP header checksum field **zeroed** on every fragment; TCP checksum left valid.
* Zeroing is the classic construction: the target's stack accepts a zero IP checksum, while an engine that validates strictly may discard the fragment or fail reassembly.
* Follow-up (not scored here): checksum computed then bit-flipped.

### 6.5 T5 — IP:Header:Protocol (50 %)

* **Inconsistent protocol:** IP protocol = 6 (TCP) on the first fragment and 253 (experimental) on every following fragment. The TCP header below stays intact.
* The target classifies the datagram from the first fragment and delivers normally. An engine that enforces protocol consistency across fragments, or that classifies from a *later* fragment, sends the reassembled stream to the wrong L4 decoder — or drops it — while the target processes the payload.
* This is preferred over 253-on-every-fragment, which the target kernel drops before the socket ever sees it. A normal HTTP client can therefore be used; a parallel raw capture is kept as evidence of what arrived.

### 6.6 T6 — IP:Header:Options (50 %)

* 40 B of options on every fragment (NOP + Record-Route padded to 40 → header length 60; payload reduced to 1,452 B so the frame stays ≤ 1,500 B).
* Option-bearing fragments usually take the slow path or bypass hardware/software fast paths, so this one tends to expose parser bugs.

---

## 7. Recording

Per run: test ID, sample SHA-256, pcap (sender + receiver), FW alert export with rule SIDs, receiver hash result, verdict, and 3-run tally. All artefacts under `analysis/runs/<testID>_<run>/`. PCAPs of a test pair must not be interleaved; use a distinct TCP source port per run.

## 8. Known Limitations

* Family/malware-type diversity is inferred from binary properties, not from AV labels — no VT/MalwareBazaar key is available.
* With a two-hop topology the T2 decoy reaches the target rather than expiring; the TTL test then measures low-TTL and duplicate-IP-ID handling instead of expiry. A longer path would exercise true expiry.
* Each technique is executed one way only, for comparability between the two runs; the alternatives listed as follow-ups are unscored.
* Packed samples were filtered out by the entropy gate; a firewall that blocks this corpus only by string match would score better here than against a packed corpus.
* A sample the ruleset simply does not carry looks identical to a successful evasion — the §5 control gate is what separates the two.

## 9. Not in this plan

L4 (TCP segmentation/TCB) and L7 (HTTP encoding/header/compression) evasions, exploit-based evasions, and the non-evasion categories of the methodology.
