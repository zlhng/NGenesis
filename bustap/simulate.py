"""Device simulator: answer requests from rules, a learned capture, or a Python handler."""
from __future__ import annotations

import importlib.util
import json
import re
import socket
import threading
import time
from typing import Callable, List, Optional, Tuple

from .netparse import conversation
from .pcapng import DIR_INBOUND, DIR_OUTBOUND, LINKTYPE_USER0, Interface, PcapngWriter, read_packets
from .replay import steps_from_frames
from .serialio import Framer, default_gap_ms, open_port


def _payload(spec: dict) -> bytes:
    if "hex" in spec:
        return bytes.fromhex(spec["hex"].replace(" ", ""))
    if "text" in spec:
        return spec["text"].encode("latin-1")
    raise ValueError(f"reply needs 'hex' or 'text': {spec}")


class Rule:
    def __init__(self, d: dict):
        self.name = d.get("name", "")
        m = d.get("match", {})
        self.exact = bytes.fromhex(m["hex"].replace(" ", "")) if "hex" in m else None
        self.prefix = bytes.fromhex(m["prefix_hex"].replace(" ", "")) if "prefix_hex" in m else None
        self.regex = re.compile(m["regex"].encode("latin-1"), re.S) if "regex" in m else None
        self.any = bool(m.get("any"))
        replies = d.get("replies") or ([d["reply"]] if d.get("reply") is not None else [])
        self.replies = [_payload(r) for r in replies]
        self.delay_ms = float(d.get("delay_ms", 0))
        self._i = 0

    def matches(self, req: bytes) -> bool:
        if self.exact is not None:
            return req == self.exact
        if self.prefix is not None:
            return req.startswith(self.prefix)
        if self.regex is not None:
            return self.regex.search(req) is not None
        return self.any

    def next_reply(self) -> Optional[bytes]:
        if not self.replies:
            return None
        r = self.replies[self._i % len(self.replies)]
        self._i += 1
        return r


class Device:
    def __init__(self, rules: Optional[dict] = None, handler_path: Optional[str] = None):
        rules = rules or {"rules": []}
        self.rules = [Rule(r) for r in rules.get("rules", [])]
        dr = rules.get("default_reply")
        self.default = _payload(dr) if dr else None
        self.handler: Optional[Callable[[bytes], Optional[bytes]]] = None
        if handler_path:
            spec = importlib.util.spec_from_file_location("bustap_handler", handler_path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            self.handler = getattr(mod, "handle")

    def respond(self, req: bytes) -> Tuple[Optional[bytes], float, str]:
        if self.handler:
            r = self.handler(req)
            if r is not None:
                return r, 0.0, "handler"
        for rule in self.rules:
            if rule.matches(req):
                return rule.next_reply(), rule.delay_ms, rule.name or "rule"
        return self.default, 0.0, "default" if self.default else "unmatched"


def learn(path: str, server_port: Optional[int] = None, iface: Optional[str] = None) -> dict:
    """Build a rules dict from a capture: each request becomes an exact rule answering with
    what followed it. Serial captures use TX/RX flags; TCP needs server_port."""
    if server_port:
        frames = conversation(path, server_port)
    else:
        frames = [(p.ts, p.direction, p.data) for p in read_packets(path)
                  if p.linktype == LINKTYPE_USER0 and (iface is None or p.if_name == iface)]
    by_req: dict = {}
    order: List[bytes] = []
    for _, req, rep in steps_from_frames(frames, DIR_OUTBOUND):
        if req not in by_req:
            by_req[req] = []
            order.append(req)
        if rep:
            by_req[req].append(rep)
    rules = []
    for i, req in enumerate(order, 1):
        reps = by_req[req]
        uniq = list(dict.fromkeys(reps))
        rule = {"name": f"learned-{i}", "match": {"hex": req.hex(" ")}}
        if len(uniq) > 1:
            rule["replies"] = [{"hex": r.hex(" ")} for r in reps]
        elif uniq:
            rule["reply"] = {"hex": uniq[0].hex(" ")}
        else:
            rule["reply"] = None
        rules.append(rule)
    return {"source": path, "default_reply": None, "rules": rules}


class Simulator:
    def __init__(self, device: Device, gap_ms: float, record: Optional[str] = None,
                 record_name: str = "sim", log=print):
        self.device = device
        self.gap_s = gap_ms / 1000.0
        self.log = log
        self.stats = {"requests": 0, "replied": 0, "unmatched": 0}
        self._stop = threading.Event()
        self._wlock = threading.Lock()
        self.rec = PcapngWriter(record, [Interface(LINKTYPE_USER0, name=record_name,
                                                   description="BusTap simulator")]) if record else None

    def _record(self, ts: float, d: int, data: bytes) -> None:
        if self.rec:
            with self._wlock:
                self.rec.write(0, ts, data, d)
                self.rec.flush()

    def _handle(self, write: Callable[[bytes], None]):
        def on_frame(ts: float, _d: int, req: bytes) -> None:
            self.stats["requests"] += 1
            self._record(ts, DIR_OUTBOUND, req)
            reply, delay, why = self.device.respond(req)
            if reply is None:
                self.stats["unmatched"] += 1
                self.log(f"<- {req.hex(' ')}   ({why}, no reply)")
                return
            if delay:
                time.sleep(delay / 1000)
            write(reply)
            self.stats["replied"] += 1
            self._record(time.time(), DIR_INBOUND, reply)
            self.log(f"<- {req.hex(' ')}\n-> {reply.hex(' ')}   ({why})")
        return on_frame

    def _pump(self, read: Callable[[], bytes], write: Callable[[bytes], None]) -> None:
        framer = Framer(DIR_OUTBOUND, self.gap_s, self._handle(write))
        while not self._stop.is_set():
            data = read()
            if data is None:
                break
            if data:
                framer.feed(data)
            else:
                framer.tick()
        framer.flush()

    # transports ---------------------------------------------------------
    def serve_serial(self, port: str, baud: int) -> None:
        ser = open_port(port, baud, min(self.gap_s / 2, 0.005))
        self.log(f"simulating on {port} @{baud}")
        try:
            self._pump(lambda: ser.read(ser.in_waiting or 1), ser.write)
        finally:
            ser.close()

    def _sock_reader(self, conn: socket.socket):
        conn.settimeout(min(self.gap_s / 2, 0.005))

        def read():
            try:
                d = conn.recv(65536)
                return d if d else None          # b'' from recv = peer closed
            except socket.timeout:
                return b""
            except OSError:
                return None
        return read

    def serve_tcp_listen(self, addr: str, ready: Optional[threading.Event] = None) -> None:
        host, port = addr.rsplit(":", 1)
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, int(port)))
        srv.listen(5)
        srv.settimeout(0.2)
        self.log(f"simulating on tcp {host}:{port} (listen)")
        if ready:
            ready.set()
        try:
            while not self._stop.is_set():
                try:
                    conn, peer = srv.accept()
                except socket.timeout:
                    continue
                self.log(f"client {peer[0]}:{peer[1]} connected")
                threading.Thread(target=self._pump, args=(self._sock_reader(conn), conn.sendall),
                                 daemon=True).start()
        finally:
            srv.close()

    def serve_tcp_connect(self, addr: str) -> None:
        host, port = addr.rsplit(":", 1)
        while not self._stop.is_set():
            try:
                conn = socket.create_connection((host, int(port)), timeout=3)
            except OSError:
                self.log(f"waiting for {host}:{port} ...")
                time.sleep(2)
                continue
            self.log(f"simulating on tcp {host}:{port} (connected)")
            self._pump(self._sock_reader(conn), conn.sendall)
            conn.close()
            self.log("disconnected, reconnecting")

    def stop(self) -> None:
        self._stop.set()
        with self._wlock:
            if self.rec:
                self.rec.close()
                self.rec = None


def load_rules(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def gap_for(baud: Optional[int], gap_ms: Optional[float]) -> float:
    if gap_ms:
        return gap_ms
    return default_gap_ms(baud) if baud else 5.0
