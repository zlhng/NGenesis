"""Export captures to CSV / JSON / hex, optionally decoded by tshark; merge with mergecap."""
from __future__ import annotations

import csv
import datetime as dt
import json
import os
from typing import List

from . import tools
from .netparse import parse
from .pcapng import LINKTYPE_USER1, read_packets

FIELDS = ["no", "time", "epoch", "iface", "linktype", "dir", "len",
          "src", "sport", "dst", "dport", "proto", "hex", "ascii"]


def _ascii(b: bytes) -> str:
    return "".join(chr(c) if 32 <= c < 127 else "." for c in b)


def rows(path: str):
    for i, p in enumerate(read_packets(path), 1):
        r = {"no": i, "time": dt.datetime.fromtimestamp(p.ts).isoformat(timespec="microseconds"),
             "epoch": f"{p.ts:.6f}", "iface": p.if_name or p.iface, "linktype": p.linktype,
             "dir": p.dir_label, "len": len(p.data), "src": "", "sport": "", "dst": "",
             "dport": "", "proto": "", "hex": p.data.hex(" "), "ascii": _ascii(p.data)}
        if p.linktype == LINKTYPE_USER1:          # Windows event: readable text, not hex dots
            r.update(proto="winevent", ascii=p.data.decode("utf-8", errors="replace"))
            yield r
            continue
        seg = parse(p.linktype, p.data)
        if seg:
            r.update(src=seg.src, sport=seg.sport, dst=seg.dst, dport=seg.dport, proto=seg.proto,
                     hex=seg.payload.hex(" "), ascii=_ascii(seg.payload), len=len(seg.payload))
        yield r


def export_file(path: str, fmt: str, out_dir: str, decode: bool = False) -> str:
    os.makedirs(out_dir, exist_ok=True)
    stem = os.path.splitext(os.path.basename(path))[0]
    out = os.path.join(out_dir, f"{stem}{'.decoded' if decode else ''}.{ 'txt' if fmt == 'hex' else fmt}")
    if decode:
        tshark = tools.need("tshark")
        if fmt == "json":
            r = tools.run([tshark, "-r", path, "-T", "json"])
        else:
            r = tools.run([tshark, "-r", path, "-T", "fields", "-E", "header=y", "-E", "separator=,",
                           "-E", "quote=d", "-e", "frame.number", "-e", "frame.time_epoch",
                           "-e", "_ws.col.Source", "-e", "_ws.col.Destination",
                           "-e", "_ws.col.Protocol", "-e", "frame.len", "-e", "_ws.col.Info"])
        with open(out, "w", encoding="utf-8", newline="") as f:
            f.write(r.stdout)
        return out
    if fmt == "csv":
        with open(out, "w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=FIELDS)
            w.writeheader()
            for r in rows(path):
                w.writerow(r)
    elif fmt == "json":
        with open(out, "w", encoding="utf-8") as f:
            json.dump(list(rows(path)), f, indent=1)
    elif fmt == "hex":
        with open(out, "w", encoding="utf-8") as f:
            for r in rows(path):
                where = f"{r['src']}:{r['sport']} > {r['dst']}:{r['dport']} " if r["src"] else ""
                f.write(f"{r['time']} {r['iface']} {r['dir'] or '--'} {where}len={r['len']}\n")
                data = bytes.fromhex(r["hex"])
                for off in range(0, len(data), 16):
                    chunk = data[off:off + 16]
                    f.write(f"  {off:04x}  {chunk.hex(' '):<47}  {_ascii(chunk)}\n")
    else:
        raise SystemExit(f"error: unknown format '{fmt}' (csv, json, hex)")
    return out


def merge(files: List[str], out: str) -> str:
    mergecap = tools.need("mergecap")
    tools.run([mergecap, "-w", out] + files)
    return out
