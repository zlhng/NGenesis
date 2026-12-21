"""Minimal pcapng writer/reader (plus classic pcap reading). No third-party deps.

Writer: SHB + IDBs + EPBs, microsecond timestamps, optional epb_flags direction.
Reader: SHB/IDB/EPB/SPB (both endians), classic pcap (us/ns).
"""
from __future__ import annotations

import os
import struct
import time
from dataclasses import dataclass, field
from typing import BinaryIO, Iterator, List, Optional

LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_USER0 = 147          # BusTap serial frames
LINKTYPE_USER1 = 148          # BusTap Windows events (one text line per event)
LINKTYPE_USBPCAP = 249

DIR_UNKNOWN = 0
DIR_INBOUND = 1               # device -> app  (RX)
DIR_OUTBOUND = 2              # app -> device  (TX)

_SHB = 0x0A0D0D0A
_IDB = 0x00000001
_SPB = 0x00000003
_EPB = 0x00000006
_BOM = 0x1A2B3C4D


def _pad4(n: int) -> int:
    return (4 - n % 4) % 4


def _opt(code: int, value: bytes) -> bytes:
    return struct.pack("<HH", code, len(value)) + value + b"\0" * _pad4(len(value))


def _opts_end(opts: bytes) -> bytes:
    return opts + struct.pack("<HH", 0, 0) if opts else b""


def _block(btype: int, body: bytes) -> bytes:
    total = 12 + len(body)
    return struct.pack("<II", btype, total) + body + struct.pack("<I", total)


@dataclass
class Interface:
    linktype: int
    name: str = ""
    snaplen: int = 262144
    tsresol: int = 6              # power of 10 (6 = us); high bit set = power of 2
    description: str = ""

    def ticks_per_sec(self) -> int:
        if self.tsresol & 0x80:
            return 2 ** (self.tsresol & 0x7F)
        return 10 ** self.tsresol


@dataclass
class Packet:
    ts: float                     # epoch seconds
    iface: int
    data: bytes
    linktype: int
    if_name: str = ""
    direction: int = DIR_UNKNOWN
    orig_len: int = 0
    comment: str = ""

    @property
    def dir_label(self) -> str:
        return {DIR_OUTBOUND: "TX", DIR_INBOUND: "RX"}.get(self.direction, "")


class PcapngWriter:
    """Writes one pcapng file. Interfaces are fixed at creation."""

    def __init__(self, path: str, interfaces: List[Interface], app: str = "BusTap"):
        self.path = path
        self.interfaces = interfaces
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
        self._f: BinaryIO = open(path, "wb")
        self.bytes_written = 0
        self.packets = 0
        shb = struct.pack("<IHHq", _BOM, 1, 0, -1) + _opts_end(_opt(4, app.encode()))
        self._w(_block(_SHB, shb))
        for itf in interfaces:
            opts = b""
            if itf.name:
                opts += _opt(2, itf.name.encode())
            if itf.description:
                opts += _opt(3, itf.description.encode())
            opts += _opt(9, bytes([6]))           # we always write microseconds
            body = struct.pack("<HHI", itf.linktype, 0, itf.snaplen) + _opts_end(opts)
            self._w(_block(_IDB, body))

    def _w(self, b: bytes) -> None:
        self._f.write(b)
        self.bytes_written += len(b)

    def write(self, iface: int, ts: float, data: bytes, direction: int = DIR_UNKNOWN,
              orig_len: Optional[int] = None, comment: str = "") -> None:
        t = int(round(ts * 1_000_000))
        cap = data[: self.interfaces[iface].snaplen]
        body = struct.pack("<IIIII", iface, (t >> 32) & 0xFFFFFFFF, t & 0xFFFFFFFF,
                           len(cap), orig_len if orig_len is not None else len(data))
        body += cap + b"\0" * _pad4(len(cap))
        opts = b""
        if comment:
            opts += _opt(1, comment.encode())
        if direction:
            opts += _opt(2, struct.pack("<I", direction & 0x3))
        body += _opts_end(opts)
        self._w(_block(_EPB, body))
        self.packets += 1

    def flush(self) -> None:
        self._f.flush()

    def close(self) -> None:
        if not self._f.closed:
            self._f.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class RotatingWriter:
    """pcapng writer that starts a new file every N seconds and/or N bytes.

    Files: <prefix>_00001.pcapng, <prefix>_00002.pcapng, ...
    """

    def __init__(self, prefix: str, interfaces: List[Interface],
                 rotate_sec: float = 0, rotate_bytes: int = 0):
        self.prefix = prefix
        self.interfaces = interfaces
        self.rotate_sec = rotate_sec
        self.rotate_bytes = rotate_bytes
        self.files: List[str] = []
        self._w: Optional[PcapngWriter] = None
        self._opened_at = 0.0
        self._open()

    def _open(self) -> None:
        if self._w:
            self._w.close()
        path = f"{self.prefix}_{len(self.files) + 1:05d}.pcapng"
        self._w = PcapngWriter(path, self.interfaces)
        self._opened_at = time.time()
        self.files.append(path)

    def write(self, iface: int, ts: float, data: bytes, direction: int = DIR_UNKNOWN,
              comment: str = "") -> None:
        if (self.rotate_sec and ts - self._opened_at >= self.rotate_sec) or \
           (self.rotate_bytes and self._w.bytes_written >= self.rotate_bytes):
            self._open()
            self._opened_at = ts
        self._w.write(iface, ts, data, direction, comment=comment)
        self._w.flush()

    def close(self) -> None:
        if self._w:
            self._w.close()


# ---------------------------------------------------------------- reading

def _parse_opts(buf: bytes, e: str) -> dict:
    out: dict = {}
    i = 0
    while i + 4 <= len(buf):
        code, ln = struct.unpack(e + "HH", buf[i:i + 4])
        if code == 0:
            break
        val = buf[i + 4:i + 4 + ln]
        out.setdefault(code, []).append(val)
        i += 4 + ln + _pad4(ln)
    return out


def read_packets(path: str) -> Iterator[Packet]:
    """Yield packets from a pcapng or classic pcap file."""
    with open(path, "rb") as f:
        head = f.read(4)
        f.seek(0)
        if head == struct.pack("<I", _SHB):
            yield from _read_pcapng(f)
        else:
            yield from _read_pcap(f)


def read_interfaces(path: str) -> List[Interface]:
    """Interfaces of the first section of a pcapng file (or the pcap link type)."""
    itfs: List[Interface] = []
    with open(path, "rb") as f:
        head = f.read(4)
        f.seek(0)
        if head != struct.pack("<I", _SHB):
            hdr = f.read(24)
            magic = struct.unpack("<I", hdr[:4])[0]
            e = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
            lt = struct.unpack(e + "I", hdr[20:24])[0]
            return [Interface(linktype=lt & 0xFFFF)]
        for btype, body, e in _blocks(f):
            if btype == _IDB:
                itfs.append(_idb(body, e))
            elif btype == _SHB and itfs:
                break
    return itfs


def _blocks(f: BinaryIO):
    e = "<"
    while True:
        hdr = f.read(8)
        if len(hdr) < 8:
            return
        btype_le = struct.unpack("<I", hdr[:4])[0]
        if btype_le == _SHB:
            bom = f.read(4)
            e = "<" if struct.unpack("<I", bom)[0] == _BOM else ">"
            total = struct.unpack(e + "I", hdr[4:8])[0]
            body = bom + f.read(total - 16)
            f.read(4)
            yield _SHB, body, e
            continue
        btype, total = struct.unpack(e + "II", hdr)
        if total < 12:
            return
        body = f.read(total - 12)
        f.read(4)
        if len(body) < total - 12:
            return
        yield btype, body, e


def _idb(body: bytes, e: str) -> Interface:
    lt, _, snap = struct.unpack(e + "HHI", body[:8])
    opts = _parse_opts(body[8:], e)
    itf = Interface(linktype=lt, snaplen=snap or 262144)
    if 2 in opts:
        itf.name = opts[2][0].decode(errors="replace")
    if 3 in opts:
        itf.description = opts[3][0].decode(errors="replace")
    if 9 in opts:
        itf.tsresol = opts[9][0][0]
    return itf


def _read_pcapng(f: BinaryIO) -> Iterator[Packet]:
    itfs: List[Interface] = []
    for btype, body, e in _blocks(f):
        if btype == _SHB:
            itfs = []
        elif btype == _IDB:
            itfs.append(_idb(body, e))
        elif btype == _EPB:
            iid, hi, lo, cap, orig = struct.unpack(e + "IIIII", body[:20])
            data = body[20:20 + cap]
            opts = _parse_opts(body[20 + cap + _pad4(cap):], e)
            itf = itfs[iid] if iid < len(itfs) else Interface(linktype=-1)
            ts = ((hi << 32) | lo) / itf.ticks_per_sec()
            direction = 0
            if 2 in opts and len(opts[2][0]) >= 4:
                direction = struct.unpack(e + "I", opts[2][0][:4])[0] & 0x3
            comment = opts[1][0].decode(errors="replace") if 1 in opts else ""
            yield Packet(ts, iid, data, itf.linktype, itf.name, direction, orig, comment)
        elif btype == _SPB:
            orig = struct.unpack(e + "I", body[:4])[0]
            itf = itfs[0] if itfs else Interface(linktype=-1)
            data = body[4:4 + min(orig, itf.snaplen)]
            yield Packet(0.0, 0, data, itf.linktype, itf.name, 0, orig)


def _read_pcap(f: BinaryIO) -> Iterator[Packet]:
    hdr = f.read(24)
    if len(hdr) < 24:
        return
    magic_le = struct.unpack("<I", hdr[:4])[0]
    if magic_le in (0xA1B2C3D4, 0xA1B23C4D):
        e = "<"
    elif magic_le in (0xD4C3B2A1, 0x4D3CB2A1):
        e = ">"
    else:
        raise ValueError("not a pcap/pcapng file")
    magic = struct.unpack(e + "I", hdr[:4])[0]
    div = 1e9 if magic == 0xA1B23C4D else 1e6
    lt = struct.unpack(e + "I", hdr[20:24])[0] & 0xFFFF
    while True:
        ph = f.read(16)
        if len(ph) < 16:
            return
        sec, frac, cap, orig = struct.unpack(e + "IIII", ph)
        data = f.read(cap)
        yield Packet(sec + frac / div, 0, data, lt, "", 0, orig)


# ---------------------------------------------------------------- partition

def copy_window(src: str, dst: str, t_from: Optional[float] = None,
                t_to: Optional[float] = None) -> int:
    """Copy packets with t_from <= ts < t_to into a new pcapng. Returns count."""
    itfs = read_interfaces(src) or [Interface(linktype=LINKTYPE_USER0)]
    n = 0
    with PcapngWriter(dst, itfs) as w:
        for p in read_packets(src):
            if t_from is not None and p.ts < t_from:
                continue
            if t_to is not None and p.ts >= t_to:
                continue
            w.write(p.iface, p.ts, p.data, p.direction, p.orig_len or None, p.comment)
            n += 1
    if n == 0:
        os.remove(dst)
    return n


def split_by_time(src: str, out_prefix: str, every_sec: float) -> List[str]:
    """Split a capture into fixed time windows. Returns created files."""
    itfs = read_interfaces(src) or [Interface(linktype=LINKTYPE_USER0)]
    out: List[str] = []
    w: Optional[PcapngWriter] = None
    win_start = None
    for p in read_packets(src):
        if win_start is None or p.ts - win_start >= every_sec:
            if w:
                w.close()
            if win_start is None:
                win_start = p.ts
            else:
                win_start += every_sec * int((p.ts - win_start) // every_sec)
            path = f"{out_prefix}_part{len(out) + 1:04d}.pcapng"
            w = PcapngWriter(path, itfs)
            out.append(path)
        w.write(p.iface, p.ts, p.data, p.direction, p.orig_len or None, p.comment)
    if w:
        w.close()
    return out


def merge_files(files: List[str], out: str) -> int:
    """Merge captures into one pcapng in timestamp order (mergecap stand-in, stdlib only).
    Each (file, interface) keeps its own interface block, link type and name."""
    import heapq
    keys: dict = {}
    for fi, path in enumerate(files):
        for ii, itf in enumerate(read_interfaces(path)):
            keys[(fi, ii)] = len(keys), itf

    def stream(fi: int, path: str):
        for p in read_packets(path):
            yield p.ts, fi, p

    n = 0
    itfs = [itf for _i, itf in sorted(keys.values(), key=lambda x: x[0])]
    with PcapngWriter(out, itfs) as w:
        for _ts, fi, p in heapq.merge(*(stream(fi, f) for fi, f in enumerate(files)),
                                      key=lambda x: (x[0], x[1])):
            idx = keys.get((fi, p.iface), (0, None))[0]
            w.write(idx, p.ts, p.data, p.direction)
            n += 1
    return n
