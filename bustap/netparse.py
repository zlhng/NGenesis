"""Just enough Ethernet/IP/TCP/UDP parsing to pull application payloads out of a capture."""
from __future__ import annotations

import ipaddress
import struct
from typing import List, NamedTuple, Optional, Tuple

from .pcapng import DIR_INBOUND, DIR_OUTBOUND, LINKTYPE_ETHERNET, LINKTYPE_NULL, read_packets


class Seg(NamedTuple):
    src: str
    sport: int
    dst: str
    dport: int
    proto: str           # 'tcp' | 'udp'
    seq: int
    flags: int
    payload: bytes


def _ip(data: bytes) -> Optional[Seg]:
    if not data:
        return None
    ver = data[0] >> 4
    if ver == 4:
        ihl = (data[0] & 0x0F) * 4
        total = struct.unpack("!H", data[2:4])[0] or len(data)
        proto = data[9]
        src, dst = str(ipaddress.IPv4Address(data[12:16])), str(ipaddress.IPv4Address(data[16:20]))
        l4 = data[ihl:total]
    elif ver == 6:
        proto = data[6]
        plen = struct.unpack("!H", data[4:6])[0]
        src, dst = str(ipaddress.IPv6Address(data[8:24])), str(ipaddress.IPv6Address(data[24:40]))
        l4 = data[40:40 + plen]
    else:
        return None
    if proto == 6 and len(l4) >= 20:
        sport, dport, seq = struct.unpack("!HHI", l4[:8])
        off = (l4[12] >> 4) * 4
        return Seg(src, sport, dst, dport, "tcp", seq, l4[13], l4[off:])
    if proto == 17 and len(l4) >= 8:
        sport, dport = struct.unpack("!HH", l4[:4])
        return Seg(src, sport, dst, dport, "udp", 0, 0, l4[8:])
    return None


def parse(linktype: int, data: bytes) -> Optional[Seg]:
    if linktype == LINKTYPE_ETHERNET:
        if len(data) < 14:
            return None
        et = struct.unpack("!H", data[12:14])[0]
        off = 14
        while et in (0x8100, 0x88A8) and len(data) >= off + 4:
            et = struct.unpack("!H", data[off + 2:off + 4])[0]
            off += 4
        if et not in (0x0800, 0x86DD):
            return None
        return _ip(data[off:])
    if linktype == LINKTYPE_NULL:          # Npcap loopback
        return _ip(data[4:])
    if linktype in (101, 12, 14, 228, 229):  # raw IP
        return _ip(data)
    return None


def conversation(path: str, server_port: int, server_ip: Optional[str] = None,
                 proto: str = "tcp") -> List[Tuple[float, int, bytes]]:
    """(ts, direction, payload) for one service; OUTBOUND = client -> server.
    TCP retransmissions (same seq + length) are dropped."""
    out = []
    seen = set()
    for p in read_packets(path):
        s = parse(p.linktype, p.data)
        if not s or s.proto != proto or not s.payload:
            continue
        if s.dport == server_port and (server_ip is None or s.dst == server_ip):
            d = DIR_OUTBOUND
        elif s.sport == server_port and (server_ip is None or s.src == server_ip):
            d = DIR_INBOUND
        else:
            continue
        if proto == "tcp":
            key = (s.src, s.sport, s.seq, len(s.payload))
            if key in seen:
                continue
            seen.add(key)
        out.append((p.ts, d, s.payload))
    return out
