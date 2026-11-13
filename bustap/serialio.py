"""Serial helpers: gap-based framing and the man-in-the-middle bridge."""
from __future__ import annotations

import threading
import time
from typing import Callable, Optional

from .pcapng import DIR_INBOUND, DIR_OUTBOUND

FrameSink = Callable[[float, int, bytes], None]   # (ts, direction, data)


def default_gap_ms(baud: int) -> float:
    """3.5 character times (11 bits/char), never below 2 ms."""
    return max(2.0, 3.5 * 11 / max(baud, 1) * 1000)


def open_port(url: str, baud: int, timeout: float):
    import serial  # pyserial
    if "://" in url:
        return serial.serial_for_url(url, baudrate=baud, timeout=timeout)
    name = url
    if name.upper().startswith("COM") and len(name) > 4 and not name.startswith("\\\\.\\"):
        name = "\\\\.\\" + name            # COM10+ needs the device path on Windows
    return serial.Serial(name, baudrate=baud, timeout=timeout)


class Framer:
    """Collects bytes of one direction and emits a frame after an idle gap."""

    def __init__(self, direction: int, gap_s: float, sink: FrameSink):
        self.direction = direction
        self.gap_s = gap_s
        self.sink = sink
        self.buf = bytearray()
        self.t0 = 0.0
        self.last = 0.0
        self.lock = threading.Lock()

    def feed(self, data: bytes, now: Optional[float] = None) -> None:
        now = now if now is not None else time.time()
        with self.lock:
            if self.buf and now - self.last >= self.gap_s:
                self._emit()
            if not self.buf:
                self.t0 = now
            self.buf += data
            self.last = now

    def tick(self, now: Optional[float] = None) -> None:
        now = now if now is not None else time.time()
        with self.lock:
            if self.buf and now - self.last >= self.gap_s:
                self._emit()

    def flush(self) -> None:
        with self.lock:
            if self.buf:
                self._emit()

    def _emit(self) -> None:
        data, self.buf = bytes(self.buf), bytearray()
        self.sink(self.t0, self.direction, data)


class SerialBridge:
    """Forwards bytes between the app-side port and the device port, framing both ways.

    app_port: the com0com end the application does NOT open (e.g. CNCB0 / COM11);
              the application opens the other end of the pair.
    dev_port: the real device port (e.g. COM1).
    """

    def __init__(self, app_port: str, dev_port: str, baud: int, sink: FrameSink,
                 gap_ms: Optional[float] = None):
        self.gap_s = (gap_ms if gap_ms else default_gap_ms(baud)) / 1000.0
        poll = min(self.gap_s / 2, 0.005)
        self.app = open_port(app_port, baud, poll)
        self.dev = open_port(dev_port, baud, poll)
        self.tx = Framer(DIR_OUTBOUND, self.gap_s, sink)
        self.rx = Framer(DIR_INBOUND, self.gap_s, sink)
        self._stop = threading.Event()
        self._threads = [
            threading.Thread(target=self._pump, args=(self.app, self.dev, self.tx), daemon=True),
            threading.Thread(target=self._pump, args=(self.dev, self.app, self.rx), daemon=True),
        ]
        self.bytes = {DIR_OUTBOUND: 0, DIR_INBOUND: 0}

    def start(self) -> "SerialBridge":
        for t in self._threads:
            t.start()
        return self

    def _pump(self, src, dst, framer: Framer) -> None:
        while not self._stop.is_set():
            try:
                data = src.read(src.in_waiting or 1)
            except Exception:
                if self._stop.is_set():
                    return
                raise
            if data:
                dst.write(data)
                framer.feed(data)
                self.bytes[framer.direction] += len(data)
            else:
                framer.tick()

    def stop(self) -> None:
        self._stop.set()
        for t in self._threads:
            t.join(timeout=1)
        self.tx.flush()
        self.rx.flush()
        for p in (self.app, self.dev):
            try:
                p.close()
            except Exception:
                pass


class MonitorReader:
    """Reads one monitor port (hub4com copy of one direction) and frames it."""

    def __init__(self, port: str, baud: int, direction: int, sink: FrameSink,
                 gap_ms: Optional[float] = None):
        gap_s = (gap_ms if gap_ms else default_gap_ms(baud)) / 1000.0
        self.port = open_port(port, baud, min(gap_s / 2, 0.005))
        self.framer = Framer(direction, gap_s, sink)
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._run, daemon=True)

    def start(self) -> "MonitorReader":
        self._t.start()
        return self

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                data = self.port.read(self.port.in_waiting or 1)
            except Exception:
                return
            if data:
                self.framer.feed(data)
            else:
                self.framer.tick()

    def stop(self) -> None:
        self._stop.set()
        self._t.join(timeout=1)
        self.framer.flush()
        try:
            self.port.close()
        except Exception:
            pass
