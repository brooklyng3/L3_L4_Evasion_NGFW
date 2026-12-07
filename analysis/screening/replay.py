#!/usr/bin/env python3
"""Replay a nuclei template's raw request against the target and time it.

Used to cross-check screening candidates: a genuine IPS block makes the socket
stall; a passed request answers quickly. Variables are substituted the way
-inject-id does it, with the template id prefixed to the path.
"""
import json, re, socket, sys, time, urllib.parse

TARGET_IP = "192.168.8.134"
PORT = 80


def request_from_template(path, tid):
    txt = open(path, errors="ignore").read()
    m = re.search(r"raw:\s*\n\s*-\s*\|?\+?\n(.*?)(?=\n\s{4}(?:payloads|attack|matchers|extractors)|\Z)", txt, re.S)
    if m:
        raw = m.group(1)
        lines = [l.rstrip() for l in raw.split("\n")]
        lines = [l[8:] if l.startswith("        ") else l for l in lines]
        req = "\n".join(lines).strip("\n")
    else:
        meth = re.search(r"method:\s*(\w+)", txt)
        p = re.search(r'path:\s*\n\s*-\s*"([^"]+)"', txt)
        if not (meth and p):
            return None
        req = "%s %s HTTP/1.1\nHost: {{Hostname}}\nAccept: */*" % (meth.group(1), p.group(1))
    req = req.replace("{{Hostname}}", TARGET_IP)
    req = req.replace("{{RootURL}}", "http://" + TARGET_IP)
    req = req.replace("{{BaseURL}}", "http://" + TARGET_IP)
    # prefix the id into the request-target on the first line
    first, _, rest = req.partition("\n")
    parts = first.split(" ")
    if len(parts) >= 2:
        tgt = parts[1]
        if tgt.startswith("{{"):
            tgt = ""
        path_only = tgt
        if path_only.startswith("http://"):
            path_only = path_only[7:]
            path_only = path_only[path_only.find("/"):] if "/" in path_only else "/"
        if not path_only.startswith("/"):
            path_only = "/" + path_only
        first = "%s /%s%s %s" % (parts[0], tid, path_only, " ".join(parts[2:]) if len(parts) > 2 else "HTTP/1.1")
    req = first + "\n" + rest
    if "\r\n" not in req:
        req = req.replace("\n", "\r\n")
    if not req.endswith("\r\n\r\n"):
        req += "\r\n" if not req.endswith("\r\n") else ""
        req += "\r\n"
    if not re.search(r"\r\nHost:", req):
        req = req.replace("\r\n", "\r\nHost: %s\r\n" % TARGET_IP, 1)
    return req


def fire(req, timeout):
    t0 = time.time()
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect((TARGET_IP, PORT))
        s.sendall(req.encode("latin1", "ignore"))
        data = s.recv(64)
        return (time.time() - t0), (data.split(b" ")[1].decode() if data[:5] == b"HTTP/" else "noresp")
    except socket.timeout:
        return (time.time() - t0), "TIMEOUT"
    except Exception as e:
        return (time.time() - t0), type(e).__name__
    finally:
        s.close()


def control(timeout=6):
    return fire("GET / HTTP/1.1\r\nHost: %s\r\nAccept: */*\r\n\r\n" % TARGET_IP, timeout)[1]


if __name__ == "__main__":
  sel = json.load(open(sys.argv[1]))
  reps = int(sys.argv[2]) if len(sys.argv) > 2 else 3
  out = []
  for item in sel:
    req = request_from_template(item["path"], item["id"])
    if req is None:
        print("%-18s %-4s SKIP (unparsed template)" % (item["id"], item["tech"])); continue
    res = [fire(req, 8)[1] for _ in range(reps)]
    ctl = control()
    blocked = sum(1 for r in res if r == "TIMEOUT")
    print("%-18s %-4s %s  ctl=%s  => %s" % (item["id"], item["tech"], ",".join(res), ctl,
          "BLOCKED" if blocked >= 2 and ctl != "TIMEOUT" else "not-blocked"))
    item["results"] = res; item["blocked"] = blocked >= 2 and ctl != "TIMEOUT"
    out.append(item)
  json.dump(out, open("crosscheck.json", "w"), indent=1)
