import glob, os, sys, json, math, collections, hashlib
import pefile

def entropy(b):
    c = collections.Counter(b); n = len(b)
    return -sum(v/n*math.log2(v/n) for v in c.values())

def main():
    for d in sys.argv[1:]:
        for p in sorted(glob.glob(d + "/*/*.bin")):
            b = open(p, "rb").read()
            row = {"path": os.path.relpath(p), "size": len(b), "entropy": round(entropy(b), 2),
                   "kind": "", "notes": []}
            head = b[:8]
            if head[:2] == b"MZ":
                try:
                    pe = pefile.PE(data=b, fast_load=True)
                    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'],
                                                           pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_RESOURCE'],
                                                           pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_DEBUG']])
                    row["kind"] = "PE32+" if pe.OPTIONAL_HEADER.Magic == 0x20b else "PE32"
                    row["machine"] = hex(pe.FILE_HEADER.Machine)
                    row["subsystem"] = pe.OPTIONAL_HEADER.Subsystem
                    row["sections"] = [s.Name.rstrip(b"\x00").decode("latin1") for s in pe.sections]
                    row["ts"] = pe.FILE_HEADER.TimeDateStamp
                    row["ts_iso"] = __import__("datetime").datetime.utcfromtimestamp(pe.FILE_HEADER.TimeDateStamp).date().isoformat() if 0 < pe.FILE_HEADER.TimeDateStamp < 2**31 else ""
                    row["dll"] = bool(pe.FILE_HEADER.Characteristics & 0x2000)
                    row["net"] = any(e.name == b".NET" or (e.name or b"").startswith(b"_Cor")
                                     for e in getattr(pe, "DIRECTORY_ENTRY_RESOURCE", type("x",(object,),{"entries":[]})()).entries) if False else False
                    try:
                        if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
                            for e in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                                if e.name and str(e.name) == ".NET":
                                    row["net"] = True
                    except Exception:
                        pass
                    try:
                        vs = pe.VS_VERSIONINFO
                        for fi in vs:
                            for st in fi.StringTable:
                                for k, v in st.entries.items():
                                    row.setdefault("vi", {})[k.decode(errors="ignore")] = v.decode(errors="ignore")[:80]
                    except Exception:
                        pass
                    try:
                        for dbg in pe.DIRECTORY_ENTRY_DEBUG:
                            pd = dbg.entry.PdbFileName
                            row["pdb"] = pd.split(b"\x00")[0].decode(errors="ignore")[:120]
                    except Exception:
                        pass
                    # suspicious markers
                    low = b.lower()
                    for m in (b"upx0", b"upx1", b"mpress", b"aspack", b"petite"):
                        if m in low[:4096] or m in [s.lower() for s in map(lambda x: x.encode(), row["sections"])]:
                            row["notes"].append("packer:" + m.decode())
                    pe.close()
                except Exception as ex:
                    row["kind"] = "MZ-unparsable"
                    row["notes"].append(str(ex)[:60])
            elif head[:4] == b"PK\x03\x04":
                row["kind"] = "ZIP"
            elif head[:4] == b"Rar!":
                row["kind"] = "RAR"
            elif b"\xd0\xcf\x11\xe0" == head:
                row["kind"] = "OLE2"
            elif head[1:4] == b"ELF":
                row["kind"] = "ELF"
            elif b"7z\xbc\xaf" in head:
                row["kind"] = "7Z"
            elif b"MSCF" in head:
                row["kind"] = "CAB"
            else:
                row["kind"] = "other"
            print(json.dumps(row))

main()
