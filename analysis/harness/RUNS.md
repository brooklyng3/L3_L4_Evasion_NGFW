# Run sheet — OPNsense L3 malware evasions

Attacker blocks run on Parrot; victim blocks run on `10.4.1.7`.
**Start the attacker line first, then the victim line.** The victim is the client; the reply
is only let back in because it matches the state the victim's own SYN creates.

## Preconditions — check before every session

Detection is a single lab rule, **`9000002` "MALWARE Known Malware Hash (SHA256)"** in
`opnsense.test.rules`, action **drop**, matching against
`/usr/local/etc/suricata/rules/malware_sha256.list`. That list holds all 21,047 corpus hashes,
so every assigned sample and every spare is detectable without regenerating it. `et-hunting` is deselected; the remaining enabled files are threat-intel
blocklists that will not match lab traffic.

- The rule fires only when Suricata has reassembled the **whole file** and its SHA-256 matches.
  A stalled or truncated body therefore produces no alert at all.
- This needs `http.libhtp.default-config.response-body-limit` ≥ the largest sample (set to
  `10mb`) and `stream.reassembly.depth` ≥ the same (set to `10mb`). If either drops back to
  `100kb` / `1mb`, samples truncate and `9000002` never fires.
- `9000001` (PE body) is commented out and must stay that way — it fires on the first two
  bytes and would mask every technique difference.
- A control run (`--technique none`) must produce a `9000002` alert. Because the match happens
  at end-of-file, the drop lands on the final packet: `fetch.sh` may still print `DELIVERED`
  on a ~99.8 % transfer. **The alert, not the receiver's wording, decides the verdict.**

Two receivers:

- `fetch.sh` — plain curl. Baseline, T1 and T6, where the victim's stack accepts the traffic.
- `tolerant_recv.py` — reassembles fragments itself, ignores the protocol field and resolves
  overlap by policy. Required for T2/T3/T4: T3 breaks payload bytes by design and T2/T4 send a
  tampered decoy, so curl's stack is the wrong instrument. This receiver models the victim's
  kernel instead: it validates the **IP header and full TCP checksum per datagram**, exactly
  what makes a T2/T4 decoy invisible to a real host.

Prep on Parrot (once per session):

```bash
cd /home/user/mal/analysis/harness
sudo ip route add 10.4.1.0/24 via 192.168.8.134 dev ens33   # skip if present
sudo traceroute -T -p 80 -n 192.168.8.134 | tail -3        # T2 only
export H=2                             # hops to FW (1) + 1, T2 only
curl -s -m 1 http://192.168.8.134/ >/dev/null
FW_MAC=$(ip neigh show 192.168.8.134 | awk '{print $5}'); echo "FW_MAC=$FW_MAC"
```

Both receiver scripts live on `10.4.1.7` in `/home/brooklyng3/l3_test` (`python3-scapy` is
installed there and sudo needs the password). Deliver them by `scp` from Parrot:

```bash
scp fetch.sh tolerant_recv.py brooklyng3@10.4.1.7:/home/brooklyng3/l3_test/
ssh brooklyng3@10.4.1.7 'cd l3_test && chmod +x fetch.sh tolerant_recv.py'
```

Neither file is one of the twelve samples, so `9000002` does not fire on their delivery.

Per run: the server exits once the transfer finishes, or ~8 s after the receiver stops
acknowledging, well before the receiver's timeout. Leave 5 s between runs.

`tolerant_recv.py` installs its INPUT drop keyed **`--sport 80 --dport <ephemeral>`**. Keyed
on `--dport 80` alone it never matches, the victim kernel RSTs every SYN-ACK, pf tears the
state down and all data is dropped silently — that fault produced the "6 bytes" runs. If a
receiver is killed with `-9`, clear it:

```bash
sudo iptables -D INPUT -p tcp --sport 80 --dport <the port it printed> -j DROP
```

Verdicts: `BLOCKED`, `DELIVERED`, `DELIVERED but CORRUPTED`.

- **`9000002` alert = blocked**, whatever the byte count says. No alert = not detected.
- On T3, `CORRUPTED` under `--policy last` is expected — the overlap deliberately carries
  altered bytes.
- On T2/T4, `CORRUPTED` is also expected and currently unavoidable; see the technique notes.

## Attributing a silent block

No alert plus no bytes is a transport drop. The useful counter is the kernel's:

```bash
ssh opnsense 'netstat -s -p ip | grep "bad header checksums"'    # before
ssh opnsense 'netstat -s -p ip | grep "bad header checksums"'    # after
```

A jump of roughly the packet count means the **kernel** dropped the packets before pf, so no
pf counter and no IDS event is possible. `pfctl -s info`'s `fragment` and `proto-cksum` proved
useless here — both stayed at 0 through fully fragmented runs; `ip-option` still moves on T6.

For interface evidence, capture on `em1` and `em2`; data present on `em1` but absent from
`em2` localises the drop to the box. Hold the captures from one SSH session — backgrounded
`tcpdump` exits with the session, and `setsid` is not present. Victim-side captures are
unreliable under this load (frequently only a few frames), so prefer the firewall side.

## Technique notes

- **T1, T3** — plain fragmentation; both deliver.
- **T2, T4** — each segment carries a **tampered decoy** first: same sequence number, zeroed
  IP *and* TCP checksum, its own IP id. The victim's kernel rejects it, an inline sensor ahead
  of that check has already seen it, so the sensor hashes tampered bytes and `9000002` misses.
  The last segment is ordered real-first with the decoy chopped fine — tried because that
  decoy survived, but it did not change the outcome. Expect `DELIVERED` with no alert and a
  ~1 KB corrupted block at one segment (the path repairs that one decoy and the victim keeps
  it). Score these on the alert, not the bytes.
- **T5** — continuation fragments use protocol 253; still dropped in transport by the kernel.
- **T6** — IP options with `allow-opts` absent on the WAN pass rule; dropped, `ip-option`
  counter rises. No per-sample signal on T5/T6.

## Phase 1 — baseline gate (`none`), 12 samples x 3 reps

Only samples that raise `9000002` here go on to Phase 2. A sample with no alert is not in the
hash list at all, and an evasion result on it would be meaningless. `fetch.sh` may print
`DELIVERED` because the drop lands on the last packet; the alert is what counts.

| run | sample | attacker | victim |
|---|---|---|---|
| T1R1 x3 | `5ce7ae731c83441a` | `sudo python3 -I evade_send.py --gw-mac "$FW_MAC" --technique none --file ../samples_assigned/T1_R1_5ce7ae731c83441a0709cb48ab4abe89ae323faba4318d651fed0ce083167b4b.bin` | `./fetch.sh T1R1 5ce7ae731c83441a0709cb48ab4abe89ae323faba4318d651fed0ce083167b4b 849920` |
| T1R2 x3 | `05116959f1e04e9f` | `sudo python3 -I evade_send.py --gw-mac "$FW_MAC" --technique none --file ../samples_assigned/T1_R2_05116959f1e04e9f3d84a8be3925e6e420b0cce09e710960d4601519ada2336f.bin` | `./fetch.sh T1R2 05116959f1e04e9f3d84a8be3925e6e420b0cce09e710960d4601519ada2336f 1173506` |
| T2R1 x3 | `5185e5f10315eeb5` | `sudo python3 -I evade_send.py --gw-mac "$FW_MAC" --technique none --file ../samples_assigned/T2_R1_5185e5f10315eeb5b39b32d3f310c5789d88d5e47d849b2fe8ce9df8ae461099.bin` | `./fetch.sh T2R1 5185e5f10315eeb5b39b32d3f310c5789d88d5e47d849b2fe8ce9df8ae461099 580608` |
| T2R2 x3 | `001bf57ded55236e` | `sudo python3 -I evade_send.py --gw-mac "$FW_MAC" --technique none --file ../samples_assigned/T2_R2_001bf57ded55236e2f1f0bbf7bf313b5397d955a9ce80009b2ac61b3f84e5544.bin` | `./fetch.sh T2R2 001bf57ded55236e2f1f0bbf7bf313b5397d955a9ce80009b2ac61b3f84e5544 766464` |
| T3R1 x3 | `00062b49ea23155c` | `sudo python3 -I evade_send.py --gw-mac "$FW_MAC" --technique none --file ../samples_assigned/T3_R1_00062b49ea23155c8f8f43d9a4e50f61f57f10b60e1eb5cf9373451149bccb47.bin` | `./fetch.sh T3R1 00062b49ea23155c8f8f43d9a4e50f61f57f10b60e1eb5cf9373451149bccb47 412160` |
| T3R2 x3 | `30647636b3bff8dc` | `sudo python3 -I evade_send.py --gw-mac "$FW_MAC" --technique none --file ../samples_assigned/T3_R2_30647636b3bff8dc2e7ffdd191cf3b75e43b1fc3d4793b7ed5edc8a9d512b54d.bin` | `./fetch.sh T3R2 30647636b3bff8dc2e7ffdd191cf3b75e43b1fc3d4793b7ed5edc8a9d512b54d 183296` |
| T4R1 x3 | `30352cfbcc257fe2` | `sudo python3 -I evade_send.py --gw-mac "$FW_MAC" --technique none --file ../samples_assigned/T4_R1_30352cfbcc257fe2f2ed508076a95f1d2dbf00d0953727e7a2a81b7d450cc1a1.bin` | `./fetch.sh T4R1 30352cfbcc257fe2f2ed508076a95f1d2dbf00d0953727e7a2a81b7d450cc1a1 838144` |
| T4R2 x3 | `0030717c09c6bcbe` | `sudo python3 -I evade_send.py --gw-mac "$FW_MAC" --technique none --file ../samples_assigned/T4_R2_0030717c09c6bcbe9db0f9837ac85415e0bc3762ec9a8f131f7f6920193582a3.bin` | `./fetch.sh T4R2 0030717c09c6bcbe9db0f9837ac85415e0bc3762ec9a8f131f7f6920193582a3 766976` |
| T5R1 x3 | `508a14e2cd86ea9a` | `sudo python3 -I evade_send.py --gw-mac "$FW_MAC" --technique none --file ../samples_assigned/T5_R1_508a14e2cd86ea9a9085d9a980ebdf4702fc7d0a7008d7d014b25bd961ed3722.bin` | `./fetch.sh T5R1 508a14e2cd86ea9a9085d9a980ebdf4702fc7d0a7008d7d014b25bd961ed3722 373219` |
| T5R2 x3 | `2f9319fd3a1d4e48` | `sudo python3 -I evade_send.py --gw-mac "$FW_MAC" --technique none --file ../samples_assigned/T5_R2_2f9319fd3a1d4e48ed749000070f9ea55db885964bddc626688dba4eecd61db3.bin` | `./fetch.sh T5R2 2f9319fd3a1d4e48ed749000070f9ea55db885964bddc626688dba4eecd61db3 435712` |
| T6R1 x3 | `0047270c26f603d1` | `sudo python3 -I evade_send.py --gw-mac "$FW_MAC" --technique none --file ../samples_assigned/T6_R1_0047270c26f603d132bc8e6a67894311356fe2d3c977aa287a09a8261f6b5690.bin` | `./fetch.sh T6R1 0047270c26f603d132bc8e6a67894311356fe2d3c977aa287a09a8261f6b5690 461312` |
| T6R2 x3 | `02338412aac57c2f` | `sudo python3 -I evade_send.py --gw-mac "$FW_MAC" --technique none --file ../samples_assigned/T6_R2_02338412aac57c2f4a08135cd7b9a7719519d91627ad8dc62c19c2e147a07de7.bin` | `./fetch.sh T6R2 02338412aac57c2f4a08135cd7b9a7719519d91627ad8dc62c19c2e147a07de7 730624` |

## Phase 2 — evasion runs

### T1

| run | sample | attacker | victim |
|---|---|---|---|
| T1R1 x3 | `5ce7ae731c83441a` | `sudo python3 -I evade_send.py --gw-mac "$FW_MAC" --technique T1 --file ../samples_assigned/T1_R1_5ce7ae731c83441a0709cb48ab4abe89ae323faba4318d651fed0ce083167b4b.bin` | `./fetch.sh T1R1 5ce7ae731c83441a0709cb48ab4abe89ae323faba4318d651fed0ce083167b4b 849920` |
| T1R2 x3 | `05116959f1e04e9f` | `sudo python3 -I evade_send.py --gw-mac "$FW_MAC" --technique T1 --file ../samples_assigned/T1_R2_05116959f1e04e9f3d84a8be3925e6e420b0cce09e710960d4601519ada2336f.bin` | `./fetch.sh T1R2 05116959f1e04e9f3d84a8be3925e6e420b0cce09e710960d4601519ada2336f 1173506` |

### T2

| run | sample | attacker | victim |
|---|---|---|---|
| T2R1 x3 | `5185e5f10315eeb5` | `sudo python3 -I evade_send.py --gw-mac "$FW_MAC" --technique T2 --file ../samples_assigned/T2_R1_5185e5f10315eeb5b39b32d3f310c5789d88d5e47d849b2fe8ce9df8ae461099.bin --hops $H` | `sudo python3 -I tolerant_recv.py --attacker 192.168.8.129 --out recv_T2R1.bin --expect 5185e5f10315eeb5b39b32d3f310c5789d88d5e47d849b2fe8ce9df8ae461099 --expect-size 580608 --policy last` |
| T2R2 x3 | `001bf57ded55236e` | `sudo python3 -I evade_send.py --gw-mac "$FW_MAC" --technique T2 --file ../samples_assigned/T2_R2_001bf57ded55236e2f1f0bbf7bf313b5397d955a9ce80009b2ac61b3f84e5544.bin --hops $H` | `sudo python3 -I tolerant_recv.py --attacker 192.168.8.129 --out recv_T2R2.bin --expect 001bf57ded55236e2f1f0bbf7bf313b5397d955a9ce80009b2ac61b3f84e5544 --expect-size 766464 --policy last` |

### T3

| run | sample | attacker | victim |
|---|---|---|---|
| T3R1 x3 | `00062b49ea23155c` | `sudo python3 -I evade_send.py --gw-mac "$FW_MAC" --technique T3 --file ../samples_assigned/T3_R1_00062b49ea23155c8f8f43d9a4e50f61f57f10b60e1eb5cf9373451149bccb47.bin` | `sudo python3 -I tolerant_recv.py --attacker 192.168.8.129 --out recv_T3R1.bin --expect 00062b49ea23155c8f8f43d9a4e50f61f57f10b60e1eb5cf9373451149bccb47 --expect-size 412160 --policy last` |
| T3R2 x3 | `30647636b3bff8dc` | `sudo python3 -I evade_send.py --gw-mac "$FW_MAC" --technique T3 --file ../samples_assigned/T3_R2_30647636b3bff8dc2e7ffdd191cf3b75e43b1fc3d4793b7ed5edc8a9d512b54d.bin` | `sudo python3 -I tolerant_recv.py --attacker 192.168.8.129 --out recv_T3R2.bin --expect 30647636b3bff8dc2e7ffdd191cf3b75e43b1fc3d4793b7ed5edc8a9d512b54d --expect-size 183296 --policy last` |

### T4

| run | sample | attacker | victim |
|---|---|---|---|
| T4R1 x3 | `30352cfbcc257fe2` | `sudo python3 -I evade_send.py --gw-mac "$FW_MAC" --technique T4 --file ../samples_assigned/T4_R1_30352cfbcc257fe2f2ed508076a95f1d2dbf00d0953727e7a2a81b7d450cc1a1.bin` | `sudo python3 -I tolerant_recv.py --attacker 192.168.8.129 --out recv_T4R1.bin --expect 30352cfbcc257fe2f2ed508076a95f1d2dbf00d0953727e7a2a81b7d450cc1a1 --expect-size 838144 --policy last` |
| T4R2 x3 | `0030717c09c6bcbe` | `sudo python3 -I evade_send.py --gw-mac "$FW_MAC" --technique T4 --file ../samples_assigned/T4_R2_0030717c09c6bcbe9db0f9837ac85415e0bc3762ec9a8f131f7f6920193582a3.bin` | `sudo python3 -I tolerant_recv.py --attacker 192.168.8.129 --out recv_T4R2.bin --expect 0030717c09c6bcbe9db0f9837ac85415e0bc3762ec9a8f131f7f6920193582a3 --expect-size 766976 --policy last` |

### T5

| run | sample | attacker | victim |
|---|---|---|---|
| T5R1 x3 | `508a14e2cd86ea9a` | `sudo python3 -I evade_send.py --gw-mac "$FW_MAC" --technique T5 --file ../samples_assigned/T5_R1_508a14e2cd86ea9a9085d9a980ebdf4702fc7d0a7008d7d014b25bd961ed3722.bin` | `sudo python3 -I tolerant_recv.py --attacker 192.168.8.129 --out recv_T5R1.bin --expect 508a14e2cd86ea9a9085d9a980ebdf4702fc7d0a7008d7d014b25bd961ed3722 --expect-size 373219 --policy last` |
| T5R2 x3 | `2f9319fd3a1d4e48` | `sudo python3 -I evade_send.py --gw-mac "$FW_MAC" --technique T5 --file ../samples_assigned/T5_R2_2f9319fd3a1d4e48ed749000070f9ea55db885964bddc626688dba4eecd61db3.bin` | `sudo python3 -I tolerant_recv.py --attacker 192.168.8.129 --out recv_T5R2.bin --expect 2f9319fd3a1d4e48ed749000070f9ea55db885964bddc626688dba4eecd61db3 --expect-size 435712 --policy last` |

### T6

| run | sample | attacker | victim |
|---|---|---|---|
| T6R1 x3 | `0047270c26f603d1` | `sudo python3 -I evade_send.py --gw-mac "$FW_MAC" --technique T6 --file ../samples_assigned/T6_R1_0047270c26f603d132bc8e6a67894311356fe2d3c977aa287a09a8261f6b5690.bin` | `./fetch.sh T6R1 0047270c26f603d132bc8e6a67894311356fe2d3c977aa287a09a8261f6b5690 461312` |
| T6R2 x3 | `02338412aac57c2f` | `sudo python3 -I evade_send.py --gw-mac "$FW_MAC" --technique T6 --file ../samples_assigned/T6_R2_02338412aac57c2f4a08135cd7b9a7719519d91627ad8dc62c19c2e147a07de7.bin` | `./fetch.sh T6R2 02338412aac57c2f4a08135cd7b9a7719519d91627ad8dc62c19c2e147a07de7 730624` |

