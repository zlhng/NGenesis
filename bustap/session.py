"""Capture sessions: start/stop all sources, markers, split and slice."""
from __future__ import annotations

import datetime as dt
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from typing import List, Optional

from . import tools, winevent
from .pcapng import (DIR_INBOUND, DIR_OUTBOUND, LINKTYPE_USER0, LINKTYPE_USER1, Interface,
                     RotatingWriter, copy_window, merge_files, split_by_time)
from .serialio import MonitorReader, SerialBridge, TimeOrder, default_gap_ms
from .winevent import EventWatcher


def _safe(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", s).strip("_") or "x"


def _now_iso(t: Optional[float] = None) -> str:
    return dt.datetime.fromtimestamp(t if t is not None else time.time()).isoformat(timespec="milliseconds")


class SizeLimit:
    """Watches the size of a running capture: warns at 80 % and at the limit, optionally stops there."""
    GB = 1000 ** 3
    DEFAULT_GB = 10.0
    EVERY = 2.0     # seconds between size checks

    def __init__(self, gb: float, stop: bool):
        self.limit, self.stop = gb * self.GB, stop
        self._next = 0.8 * self.limit
        self._due = 0.0

    def due(self) -> bool:
        now = time.monotonic()
        if self.limit <= 0 or now < self._due:
            return False
        self._due = now + self.EVERY
        return True

    def check(self, size: int) -> tuple:
        """(message or "", stop now?). Without stop it warns again at every further multiple of the limit."""
        if self.limit <= 0 or size < self._next:
            return "", False
        used, cap = f"{size / self.GB:.2f} GB", f"{self.limit / self.GB:g} GB"
        if size < self.limit:
            self._next = self.limit
            then = "capture stops there" if self.stop else "capture will keep running"
            return f"warning: capture is {used}, close to the {cap} limit ({then})", False
        if self.stop:
            return f"capture reached the {cap} limit ({used}): stopping", True
        self._next = (size // self.limit + 1) * self.limit
        return f"warning: capture is {used}, over the {cap} limit, still recording", False


class SerialSpec:
    """APP:DEV@baud  e.g. CNCB0:COM1@115200  (app opens the other end of the com0com pair)."""

    def __init__(self, text: str):
        # a port is a name (COM1, CNCB0, /dev/ttyS0) or a pyserial URL (socket://host:port)
        port = r"(?:[a-z]+://[^:@]+:\d+|[^:@]+)"
        m = re.fullmatch(rf"({port}):({port})(?:@(\d+))?", text.strip())
        if not m:
            raise SystemExit(f"error: bad --serial '{text}', expected APP_PORT:DEVICE_PORT@baud")
        self.app, self.dev = m.group(1), m.group(2)
        self.baud = int(m.group(3) or 9600)


class ComSpec:
    """Direct capture on the PC's own COM ports, no com0com:
    PORT@baud            listen on one port; every frame is RX (what the line sends to the PC)
    TXPORT+RXPORT@baud   two-port Y-cable tap: TXPORT hears app->device, RXPORT device->app
    """

    def __init__(self, text: str):
        port = r"(?:[a-z]+://[^:@+]+:\d+|[^:@+]+)"
        m = re.fullmatch(rf"({port})(?:\+({port}))?(?:@(\d+))?", text.strip())
        if not m:
            raise SystemExit(f"error: bad --com '{text}', expected PORT@baud or TXPORT+RXPORT@baud")
        first, second = m.group(1), m.group(2)
        self.tx, self.rx = (first, second) if second else (None, first)
        self.baud = int(m.group(3) or 9600)

    @property
    def name(self) -> str:
        return self.rx if self.tx is None else f"{self.tx}+{self.rx}"


def com_specs(items: List[str]) -> List[ComSpec]:
    """--com values -> ComSpecs; 'all@baud' = listen on every COM port this PC has, like --eth all."""
    out: List[ComSpec] = []
    for item in items:
        port, _, baud = item.strip().partition("@")
        if port.lower() == "all":
            ports = [p["device"] for p in tools.list_com_ports()]
            if not ports:
                raise SystemExit("error: --com all: no COM ports found on this PC")
            out += [ComSpec(f"{d}@{baud}" if baud else d) for d in ports]
        else:
            out.append(ComSpec(item))
    seen, uniq = set(), []
    for c in out:
        if c.name.upper() not in seen:
            seen.add(c.name.upper())
            uniq.append(c)
    return uniq


class Session:
    ONE_FILE = "capture_all.pcapng"

    def __init__(self, root: str, name: str, log=print, one_file: bool = False):
        """one_file: at stop, merge every source (Ethernet, USB, COM) into capture_all.pcapng."""
        self.log = log
        self.one_file = one_file
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        self.dir = os.path.abspath(os.path.join(root, f"{_safe(name)}_{stamp}"))
        os.makedirs(self.dir, exist_ok=True)
        self.meta = {"name": name, "dir": self.dir, "started": None, "stopped": None,
                     "sources": [], "files": [], "tool": "bustap"}
        self.procs: List[subprocess.Popen] = []
        self.feeders: List[subprocess.Popen] = []      # USBPcapCMD processes piping into dumpcap
        self._tshark_usb: Optional[List[str]] = None
        self.serial_objs: list = []
        self.writers: List[RotatingWriter] = []
        self.closers: list = []                        # other open files (events.jsonl)
        self._lock = threading.Lock()

    # ------------------------------------------------------------ sources
    def add_dumpcap(self, iface: str, kind: str, rotate_sec: int, rotate_mb: int,
                    label: Optional[str] = None) -> None:
        """label: friendly adapter name (e.g. 'Ethernet 2') used for the file name."""
        feeder = None
        if kind == "usb":
            if not tools.is_admin():
                self.log("warning: USB capture needs administrator rights; "
                         "run as administrator or this USB source records nothing")
            if self._tshark_usb is None:
                self._tshark_usb = tools.tshark_usb_interfaces()
            if iface in self._tshark_usb:
                exe = tools.need("tshark")                       # tshark runs the USBPcap extcap
            else:   # Wireshark lacks the extcap: USBPcapCMD -> pcap stream -> dumpcap -> pcapng
                exe = tools.need("dumpcap")
                feeder = [tools.need("USBPcapCMD"), "-d", iface, "-o", "-", "-A"]
        else:
            exe = tools.need("dumpcap")
        stem = f"{kind}_{_safe(label or iface)}"
        taken = {os.path.basename(x["cmd"][x["cmd"].index("-w") + 1])
                 for x in self.meta["sources"] if "cmd" in x and "-w" in x["cmd"]}
        n, out = 1, os.path.join(self.dir, stem + ".pcapng")
        while os.path.basename(out) in taken:
            n += 1
            out = os.path.join(self.dir, f"{stem}_{n}.pcapng")
        args = [exe, "-i", "-" if feeder else iface, "-w", out, "-q"]
        if rotate_sec:
            args += ["-b", f"duration:{rotate_sec}"]
        if rotate_mb:
            args += ["-b", f"filesize:{rotate_mb * 1000}"]
        if os.path.basename(exe).lower().startswith("tshark"):
            args.insert(1, "-Q")
        flags = subprocess.CREATE_NEW_PROCESS_GROUP if tools.IS_WIN else 0
        stdin = None
        if feeder:
            f = tools.popen(feeder, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            creationflags=flags)
            self.feeders.append(f)
            stdin = f.stdout
        p = tools.popen(args, stdin=stdin, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                        creationflags=flags)
        if stdin:
            stdin.close()          # dumpcap owns the pipe now; it sees EOF when the feeder ends
        self.procs.append(p)
        if feeder:
            args = feeder + ["|"] + args
        self.meta["sources"].append({"kind": kind, "iface": iface, "label": label or iface,
                                     "cmd": args})

    def _serial_writer(self, spec: SerialSpec, rotate_sec: int, rotate_mb: int) -> RotatingWriter:
        return self._writer(spec.dev, f"BusTap serial {spec.app}<->{spec.dev} @{spec.baud}",
                            rotate_sec, rotate_mb)

    def _writer(self, name: str, desc: str, rotate_sec: int, rotate_mb: int) -> RotatingWriter:
        itf = Interface(LINKTYPE_USER0, name=name, description=desc)
        w = RotatingWriter(os.path.join(self.dir, f"serial_{_safe(name)}"), [itf],
                           rotate_sec, rotate_mb * 1_000_000)
        self.writers.append(w)
        return w

    def _sink(self, w: RotatingWriter, echo: bool):
        def sink(ts: float, direction: int, data: bytes) -> None:
            with self._lock:
                w.write(0, ts, data, direction)
            if echo:
                arrow = "TX ->" if direction == DIR_OUTBOUND else "RX <-"
                self.log(f"{_now_iso(ts)} {arrow} {data.hex(' ')}")
        return sink

    def add_serial_bridge(self, spec: SerialSpec, gap_ms: Optional[float], rotate_sec: int,
                          rotate_mb: int, echo: bool) -> None:
        w = self._serial_writer(spec, rotate_sec, rotate_mb)
        b = SerialBridge(spec.app, spec.dev, spec.baud, self._sink(w, echo), gap_ms).start()
        self.serial_objs.append(b)
        self.meta["sources"].append({"kind": "serial", "backend": "bridge", "app": spec.app,
                                     "dev": spec.dev, "baud": spec.baud,
                                     "gap_ms": gap_ms or default_gap_ms(spec.baud)})

    def add_serial_hub4com(self, spec: SerialSpec, mon: str, gap_ms: Optional[float],
                           rotate_sec: int, rotate_mb: int, echo: bool) -> None:
        """mon = 'CNCB1=COM21,CNCB2=COM22': hub4com writes TX copy to CNCB1, RX copy to CNCB2;
        BusTap reads the other ends COM21 / COM22."""
        try:
            (tx_hub, tx_read), (rx_hub, rx_read) = [x.split("=") for x in mon.split(",")]
        except ValueError:
            raise SystemExit("error: --hub-mon must be TXHUB=TXREAD,RXHUB=RXREAD, e.g. CNCB1=COM21,CNCB2=COM22")
        exe = tools.need("hub4com")
        dev = lambda p: p if p.startswith("\\\\.\\") else "\\\\.\\" + p
        args = [exe, f"--baud={spec.baud}", "--route=0:1", "--route=1:0", "--route=0:2",
                "--route=1:3", dev(spec.app), dev(spec.dev), dev(tx_hub), dev(rx_hub)]
        self.procs.append(tools.popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE))
        time.sleep(0.5)
        w = self._serial_writer(spec, rotate_sec, rotate_mb)
        sink = self._sink(w, echo)
        order = TimeOrder(sink)
        self.serial_objs.append(
            MonitorReader(tx_read, spec.baud, DIR_OUTBOUND, sink, gap_ms, order).start())
        self.serial_objs.append(
            MonitorReader(rx_read, spec.baud, DIR_INBOUND, sink, gap_ms, order).start())
        self.meta["sources"].append({"kind": "serial", "backend": "hub4com", "app": spec.app,
                                     "dev": spec.dev, "baud": spec.baud, "monitor": mon,
                                     "cmd": args})

    def add_serial_direct(self, spec: ComSpec, gap_ms: Optional[float], rotate_sec: int,
                          rotate_mb: int, echo: bool) -> None:
        """Read the PC's own COM port(s) directly. Listen mode keeps the port open, so the
        application must not use it; a Y-cable tap only listens and never sends."""
        mode = "listen" if spec.tx is None else "tap"
        desc = (f"BusTap direct {spec.rx} @{spec.baud}" if mode == "listen" else
                f"BusTap tap TX={spec.tx} RX={spec.rx} @{spec.baud}")
        w = self._writer(spec.name, desc, rotate_sec, rotate_mb)
        order = TimeOrder(self._sink(w, echo))
        readers = [(spec.rx, DIR_INBOUND)] + ([(spec.tx, DIR_OUTBOUND)] if spec.tx else [])
        for port, direction in readers:
            self.serial_objs.append(
                MonitorReader(port, spec.baud, direction, None, gap_ms, order).start())
        self.meta["sources"].append({"kind": "serial", "backend": mode, "dev": spec.name,
                                     "tx": spec.tx, "rx": spec.rx, "baud": spec.baud,
                                     "gap_ms": gap_ms or default_gap_ms(spec.baud)})

    def add_events(self, logs: List[str], rotate_sec: int, rotate_mb: int, echo: bool,
                   interval: float = 1.0) -> Optional[EventWatcher]:
        """Windows event logs next to the bus traffic: events_*.pcapng (USER1, one interface per
        log) + events.jsonl. Read-only; logs that are missing or need admin are skipped with a warning."""
        watcher = EventWatcher(logs, lambda e: None, self.log, interval).open()
        if not watcher.active:
            self.log("warning: no readable event log; Windows events are not recorded")
            return None
        itfs = [Interface(LINKTYPE_USER1, name=f"winevent:{n}", description=f"Windows event log {n}")
                for n in watcher.active]
        index = {n.lower(): i for i, n in enumerate(watcher.active)}
        w = RotatingWriter(os.path.join(self.dir, "events"), itfs, rotate_sec, rotate_mb * 1_000_000)
        self.writers.append(w)
        jsonl = open(os.path.join(self.dir, "events.jsonl"), "a", encoding="utf-8")
        self.closers.append(jsonl)

        def sink(e: dict) -> None:
            i = index.get(e["log"].lower(), 0)
            with self._lock:
                w.write(i, e["ts"] or time.time(), winevent.line(e).encode("utf-8"),
                        comment=winevent.summary(e))
                jsonl.write(json.dumps(e, ensure_ascii=False) + "\n")
                jsonl.flush()
            if echo:
                self.log(f"event {winevent.line(e)[:200]}")
        watcher.sink = sink
        watcher.start()
        self.serial_objs.append(watcher)          # stopped (and drained) before writers close
        self.meta["sources"].append({"kind": "events", "logs": watcher.active,
                                     "file": "events_*.pcapng", "jsonl": "events.jsonl"})
        return watcher

    # ------------------------------------------------------------ lifecycle
    def start(self) -> None:
        self.meta["started"] = time.time()
        self.meta["started_iso"] = _now_iso(self.meta["started"])
        self.save()

    def size_bytes(self) -> int:
        """Bytes recorded so far (os.stat per file: directory listings lag for files still open)."""
        total = 0
        for f in list_captures(self.dir) + ["events.jsonl"]:
            try:
                total += os.stat(os.path.join(self.dir, f)).st_size
            except OSError:
                pass
        return total

    def mark(self, label: str, t: Optional[float] = None) -> None:
        add_marker(self.dir, label, t)

    def stop(self) -> None:
        for s in self.serial_objs:
            s.stop()
        for w in self.writers:
            w.close()
        for c in self.closers:
            c.close()
        for f in self.feeders:     # end the USB streams first so dumpcap closes its files itself
            if f.poll() is None:
                f.terminate()
        for f in self.feeders:
            try:
                f.wait(timeout=2)
            except subprocess.TimeoutExpired:
                f.kill()
        if self.feeders:
            time.sleep(0.3)
        for p in self.procs:
            if p.poll() is None:
                p.terminate()
        for p in self.procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
            err = p.stderr.read().decode(errors="replace").strip() if p.stderr else ""
            if p.returncode not in (0, 1, None, -15, 15) and err:
                self.log(f"warning: capture process said: {err[:400]}")
        for src in self.meta["sources"]:
            if "-w" in src.get("cmd", []):
                stem = os.path.splitext(src["cmd"][src["cmd"].index("-w") + 1])[0]
                if not glob.glob(stem + "*"):
                    self.log(f"warning: {src['kind']} {src.get('label', src['iface'])} recorded "
                             "nothing (no rights, or the interface is down)")
        self.meta["stopped"] = time.time()
        self.meta["stopped_iso"] = _now_iso(self.meta["stopped"])
        if self.one_file:
            self._merge_all()
        self.save()

    def _merge_all(self) -> None:
        parts = [f for f in list_captures(self.dir) if f != self.ONE_FILE]
        if not parts:
            return
        out = os.path.join(self.dir, self.ONE_FILE)
        paths = [os.path.join(self.dir, f) for f in parts]
        need, free = sum(os.path.getsize(p) for p in paths), shutil.disk_usage(self.dir).free
        if free < need * 1.05:
            self.log(f"warning: not enough free disk to merge into one file (needs {need / 1e9:.1f} GB, "
                     f"{free / 1e9:.1f} GB free), parts kept")
            return
        exe = tools.find("mergecap")
        try:
            if exe:     # keeps every block of dumpcap/USBPcap files untouched
                tools.run([exe, "-F", "pcapng", "-w", out] + paths)
            else:
                merge_files(paths, out)
        except (SystemExit, OSError, ValueError) as e:
            self.log(f"warning: could not merge into one file, parts kept: {e}")
            if os.path.exists(out):     # half-written: would count every packet twice next to the parts
                os.remove(out)
            return
        for p in paths:
            os.remove(p)
        self.meta["merged_from"] = parts
        self.log(f"merged {len(parts)} source file(s) -> {self.ONE_FILE}")

    def save(self) -> None:
        self.meta["files"] = list_captures(self.dir)
        with open(os.path.join(self.dir, "session.json"), "w") as f:
            json.dump(self.meta, f, indent=2)


# ---------------------------------------------------------------- helpers on a session dir

def list_captures(session_dir: str) -> List[str]:
    files = []
    for pat in ("*.pcapng", "*.pcap"):
        files += glob.glob(os.path.join(session_dir, pat))
    return sorted(os.path.basename(f) for f in files)


def load_meta(session_dir: str) -> dict:
    p = os.path.join(session_dir, "session.json")
    if not os.path.exists(p):
        raise SystemExit(f"error: {session_dir} is not a BusTap session (no session.json)")
    with open(p) as f:
        return json.load(f)


def add_marker(session_dir: str, label: str, t: Optional[float] = None) -> dict:
    # same microsecond precision as packet timestamps, so a frame stamped at the very instant
    # of the marker is not sliced off by sub-microsecond rounding
    m = {"t": round(t if t is not None else time.time(), 6), "label": label}
    m["iso"] = _now_iso(m["t"])
    with open(os.path.join(session_dir, "markers.jsonl"), "a") as f:
        f.write(json.dumps(m) + "\n")
    return m


def read_markers(session_dir: str) -> List[dict]:
    p = os.path.join(session_dir, "markers.jsonl")
    if not os.path.exists(p):
        return []
    with open(p) as f:
        return [json.loads(line) for line in f if line.strip()]


def resolve_time(session_dir: str, spec: Optional[str]) -> Optional[float]:
    """A marker label, '+12.5' (seconds after session start), an epoch, or an ISO time."""
    if spec is None:
        return None
    for m in read_markers(session_dir):
        if m["label"] == spec:
            return float(m["t"])
    if spec.startswith("+"):
        return float(load_meta(session_dir)["started"]) + float(spec[1:])
    try:
        return float(spec)
    except ValueError:
        pass
    try:
        return dt.datetime.fromisoformat(spec).timestamp()
    except ValueError:
        raise SystemExit(f"error: '{spec}' is not a marker, +seconds, epoch or ISO time")


def slice_session(session_dir: str, t_from: Optional[str], t_to: Optional[str]) -> str:
    a, b = resolve_time(session_dir, t_from), resolve_time(session_dir, t_to)
    name = f"slice_{_safe(t_from or 'start')}_to_{_safe(t_to or 'end')}"
    out_dir = os.path.join(session_dir, "slices", name)
    os.makedirs(out_dir, exist_ok=True)
    meta = load_meta(session_dir)
    total = 0
    for f in list_captures(session_dir):
        total += copy_window(os.path.join(session_dir, f), os.path.join(out_dir, f), a, b)
    sub = dict(meta, dir=out_dir, parent=session_dir, window=[a, b], name=name,
               files=list_captures(out_dir))
    with open(os.path.join(out_dir, "session.json"), "w") as fh:
        json.dump(sub, fh, indent=2)
    with open(os.path.join(out_dir, "markers.jsonl"), "w") as fh:
        for m in read_markers(session_dir):
            if (a is None or m["t"] >= a) and (b is None or m["t"] < b):
                fh.write(json.dumps(m) + "\n")
    print(f"{total} packets -> {out_dir}")
    return out_dir


def split_session(session_dir: str, every_sec: float) -> List[str]:
    out_dir = os.path.join(session_dir, "split")
    os.makedirs(out_dir, exist_ok=True)
    made = []
    for f in list_captures(session_dir):
        stem = os.path.splitext(f)[0]
        made += split_by_time(os.path.join(session_dir, f), os.path.join(out_dir, stem), every_sec)
    return made
