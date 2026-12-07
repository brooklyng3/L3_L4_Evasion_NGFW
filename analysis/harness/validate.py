#!/usr/bin/env python3
"""Dry-run every assigned sample through every technique and assert the packet
shapes are what the plan says. Run on the attacker VM; needs no network."""
import csv, subprocess, sys, tempfile, os
from scapy.all import IP, TCP, rdpcap

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SAMPLE = sys.argv[1] if len(sys.argv) > 1 else None

def build(tech, path, pcap):
    cmd = [sys.executable, "-I", os.path.join(HERE, "evade_send.py"),
           "--gw", "192.168.8.1", "--bind", "192.168.8.129",
           "--identity", "192.168.8.129:8080", "--technique", tech,
           "--file", path, "--dry-run", "--pcap", pcap]
    subprocess.run(cmd, check=True, capture_output=True)

def check(tech, pcap, size):
    pkts = [p for p in rdpcap(pcap) if IP in p]
    frags = [p for p in pkts if p[IP].flags.MF or p[IP].frag]
    errs = []
    if tech == "none":
        if frags: errs.append("%d fragments in baseline" % len(frags))
    else:
        if not frags: errs.append("no fragmentation")
    if tech == "T3":
        prev_end = None
        for p in frags:
            off = p[IP].frag * 8
            if prev_end is not None and off < prev_end: break
            prev_end = off + len(p[IP].payload)
        else:
            errs.append("no overlap")
    if tech == "T5":
        protos = {p[IP].proto for p in frags}
        if not (6 in protos and 253 in protos): errs.append("protos %s" % protos)
    if tech == "T2":
        ttls = {p[IP].ttl for p in frags}
        if not (ttls == {2} or 2 in ttls): errs.append("ttls %s" % ttls)
    if tech == "T4":
        if any(p[IP].chksum for p in frags): errs.append("checksum not zeroed")
    if tech == "T6":
        if not all(p[IP].ihl * 4 == 60 for p in frags if p[IP].frag == 0):
            errs.append("options missing")
    if any(len(p) > 1514 for p in pkts): errs.append("frame > MTU")
    per_id = {}
    for p in frags:
        per_id.setdefault(p[IP].id, []).append((p[IP].frag, bool(p[IP].flags.MF)))
    for ident, fl in per_id.items():
        uniq, seen = [], set()
        for f in fl:                      # T2 sends each datagram twice
            if f[0] not in seen:
                seen.add(f[0]); uniq.append(f)
        if [f[0] for f in uniq] != sorted(f[0] for f in uniq):
            errs.append("offsets out of order in id %d" % ident)
        if uniq and uniq[-1][1]:
            errs.append("last fragment still MF in id %d" % ident)
        if any(f[1] for f in uniq[:-1]) is False:
            errs.append("MF missing in id %d" % ident)
    return errs, len(pkts), len(frags)

def main():
    rows = list(csv.DictReader(open(os.path.join(ROOT, "assignments.csv"))))
    if SAMPLE: rows = [r for r in rows if SAMPLE in r["path"]]
    bad = 0
    for r in rows:
        path = os.path.join(ROOT, "samples_assigned",
                            "%s_%s_%s.bin" % (r["test"], r["run"], r["sha256"]))
        for tech in ("none", r["test"]):
            with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
                pcap = f.name
            build(tech, path, pcap)
            errs, n, nf = check(tech, pcap, os.path.getsize(path))
            print("%-4s %-5s frames=%-5d frags=%-5d %s" %
                  (r["test"], tech, n, nf, "OK" if not errs else "FAIL " + "; ".join(errs)))
            bad += bool(errs)
            os.unlink(pcap)
    print("\n%d failing constructions" % bad)
    sys.exit(1 if bad else 0)

main()
