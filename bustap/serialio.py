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


class TimeOrder:
    """Passes the frames of several Framers to one sink in timestamp order.

    Every direction is framed on its own thread, so a short reply can be emitted before the
    request that caused it. A frame is held back while another framer still buffers an
    earlier one; replay and learn rely on the file being in time order.
    """

    def __init__(self, sink: FrameSink):
        self.sink = sink
        self.framers: list = []
        self.held: list = []
        self.lock = threading.Lock()
        self._clock = threading.Lock()
        self._last = 0.0

    def now(self) -> float:
        """Wall-clock time that never repeats or goes back, whatever the timer resolution."""
        with self._clock:
            self._last = max(time.time(), self._last + 1e-6)
            return self._last

    def framer(self, direction: int, gap_s: float) -> Framer:
        f = Framer(direction, gap_s, self._push)
        self.framers.append(f)
        return f

    def _push(self, ts: float, direction: int, data: bytes) -> None:
        with self.lock:
            self.held.append((ts, direction, data))
            self._release()

    def release(self) -> None:
        with self.lock:
            self._release()

    def _release(self) -> None:
        pending = [f.t0 for f in self.framers if f.buf]
        horizon = min(pending) if pending else float("inf")
        self.held.sort(key=lambda fr: fr[0])
        while self.held and self.held[0][0] <= horizon:
            self.sink(*self.held.pop(0))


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
        self.order = TimeOrder(sink)
        self.tx = self.order.framer(DIR_OUTBOUND, self.gap_s)
        self.rx = self.order.framer(DIR_INBOUND, self.gap_s)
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
                now = self.order.now()     # stamp before forwarding: the reply must be later
                dst.write(data)
                framer.feed(data, now)
                self.bytes[framer.direction] += len(data)
            else:
                framer.tick()

    def stop(self) -> None:
        self._stop.set()
        for t in self._threads:
            t.join(timeout=1)
        self.tx.flush()
        self.rx.flush()
        self.order.release()
        for p in (self.app, self.dev):
            try:
                p.close()
            except Exception:
                pass


class MonitorReader:
    """Reads one monitor port (hub4com copy of one direction) and frames it."""

    def __init__(self, port: str, baud: int, direction: int, sink: FrameSink,
                 gap_ms: Optional[float] = None, order: Optional[TimeOrder] = None):
        """Give both directions the same `order` (then `sink` is unused) to keep time order."""
        gap_s = (gap_ms if gap_ms else default_gap_ms(baud)) / 1000.0
        self.port = open_port(port, baud, min(gap_s / 2, 0.005))
        self.order = order
        self.framer = order.framer(direction, gap_s) if order else Framer(direction, gap_s, sink)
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
                self.framer.feed(data, self.order.now() if self.order else None)
            else:
                self.framer.tick()

    def stop(self) -> None:
        self._stop.set()
        self._t.join(timeout=1)
        self.framer.flush()
        if self.order:
            self.order.release()
        try:
            self.port.close()
        except Exception:
            pass
