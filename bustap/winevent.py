"""Windows event log capture.

Polls `wevtutil` (built into Windows, read-only) about once a second for events newer than the
last one seen, per log. A capture session stores each event twice:
  * events_00001.pcapng  LINKTYPE_USER1, one interface per log ("winevent:System"), each packet a
                         UTF-8 text line, the event's own timestamp, and a packet comment
                         ("ERROR Service Control Manager 7000") that Wireshark shows as a column;
  * events.jsonl         one JSON object per event with every field, for scripts.
USER1 keeps events apart from serial (USER0): replay, simulate and learn never read them.
"""
from __future__ import annotations

import datetime as dt
import re
import subprocess
import threading
import xml.etree.ElementTree as ET
from typing import Callable, Dict, List, Optional

from . import tools

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
LEVELS = {0: "INFO", 1: "CRITICAL", 2: "ERROR", 3: "WARNING", 4: "INFO", 5: "VERBOSE"}
DEFAULT_LOGS = ["System", "Application"]
# short names for the logs most useful next to bus traffic
ALIASES = {
    "pnp": "Microsoft-Windows-Kernel-PnP/Configuration",
    "usb": "Microsoft-Windows-DriverFrameworks-UserMode/Operational",
}
SUGGESTED = {
    "System": "drivers, NIC link up/down, services",
    "Application": "application errors and crashes",
    "pnp": "devices added / removed (USB, COM adapters)",
    "usb": "USB device connects (off by default in Windows)",
    "Security": "logons, needs administrator",
}
MAX_PER_POLL = 500
_ACCESS_DENIED, _NO_SUCH_LOG = 5, 15007


class EventLogError(Exception):
    def __init__(self, code: int, text: str):
        super().__init__(text)
        self.code = code


def parse_logs(items: List[str]) -> List[str]:
    """['System,pnp', 'default'] -> full log names, 'default' = System + Application."""
    out: List[str] = []
    for item in items:
        for part in item.split(","):
            part = part.strip()
            if not part:
                continue
            names = DEFAULT_LOGS if part.lower() == "default" else [ALIASES.get(part.lower(), part)]
            for n in names:
                if n.lower() not in (o.lower() for o in out):
                    out.append(n)
    return out


def _decode(b: bytes) -> str:
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return b.decode("mbcs" if tools.IS_WIN else "latin-1", errors="replace")


def wevtutil(args: List[str]) -> str:
    r = tools.run_hidden([tools.need("wevtutil")] + args, capture_output=True)
    if r.returncode != 0:
        raise EventLogError(r.returncode, " ".join(_decode(r.stderr).split()) or f"exit {r.returncode}")
    return _decode(r.stdout)


def _ts(system_time: str) -> float:
    """'2026-12-21T10:19:34.6679625Z' -> epoch (7 fraction digits trimmed to microseconds)."""
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?Z?", system_time.strip())
    if not m:
        return 0.0
    frac = (m.group(2) or "0")[:6].ljust(6, "0")
    return dt.datetime.fromisoformat(f"{m.group(1)}.{frac}+00:00").timestamp()


def parse_events(xml_text: str) -> List[dict]:
    """wevtutil qe ... /f:RenderedXml /e:Events output -> event dicts, in file order."""
    xml_text = xml_text.strip()
    if not xml_text:
        return []
    events = []
    for ev in ET.fromstring(xml_text):
        sysb = ev.find(NS + "System")
        if sysb is None:
            continue
        text = lambda tag: (sysb.findtext(NS + tag) or "").strip()
        prov = sysb.find(NS + "Provider")
        tc = sysb.find(NS + "TimeCreated")
        level = int(text("Level") or 0)
        rinfo = ev.find(NS + "RenderingInfo")
        message = (rinfo.findtext(NS + "Message") or "") if rinfo is not None else ""
        level_name = (rinfo.findtext(NS + "Level") or "") if rinfo is not None else ""
        data: Dict[str, str] = {}
        ed = ev.find(NS + "EventData")
        if ed is not None:
            for i, d in enumerate(ed.findall(NS + "Data")):
                data[d.get("Name") or f"param{i + 1}"] = (d.text or "").strip()
        ts = _ts(tc.get("SystemTime", "")) if tc is not None else 0.0
        events.append({
            "log": text("Channel"),
            "record": int(text("EventRecordID") or 0),
            "ts": ts,
            "time": dt.datetime.fromtimestamp(ts).isoformat(timespec="milliseconds") if ts else "",
            "level": level,
            "level_name": (level_name or LEVELS.get(level, str(level))).upper(),
            "provider": prov.get("Name", "") if prov is not None else "",
            "event_id": int(re.sub(r"\D", "", text("EventID")) or 0),
            "computer": text("Computer"),
            "message": " ".join(message.split()) or "; ".join(f"{k}={v}" for k, v in data.items()),
            "data": data,
        })
    return events


def summary(e: dict) -> str:
    return f"{e['level_name']} {e['provider']} {e['event_id']}"


def line(e: dict) -> str:
    """The packet text Wireshark shows: time, level, log, source, id, message."""
    return f"{e['time']} {e['level_name']} [{e['log']}] {e['provider']} {e['event_id']}: {e['message']}"


def log_state(log: str) -> str:
    """'enabled', 'disabled', 'missing' or 'denied'."""
    try:
        out = wevtutil(["gl", log])
    except EventLogError as e:
        return "missing" if e.code == _NO_SUCH_LOG else ("denied" if e.code == _ACCESS_DENIED else "missing")
    m = re.search(r"^enabled:\s*(\w+)", out, re.M | re.I)
    return "enabled" if not m or m.group(1).lower() == "true" else "disabled"


def latest_record(log: str) -> int:
    evs = parse_events(wevtutil(["qe", log, "/c:1", "/rd:true", "/f:xml", "/e:Events"]))
    return evs[0]["record"] if evs else 0


def new_events(log: str, after: int, limit: int = MAX_PER_POLL) -> List[dict]:
    return parse_events(wevtutil(["qe", log, f"/q:*[System[EventRecordID>{after}]]", f"/c:{limit}",
                                  "/f:RenderedXml", "/e:Events"]))


class EventWatcher:
    """Hands every new event of the given logs to sink(event), oldest first, until stop()."""

    def __init__(self, logs: List[str], sink: Callable[[dict], None], log: Callable[[str], None] = print,
                 interval: float = 1.0):
        self.logs, self.sink, self.log, self.interval = logs, sink, log, interval
        self.last: Dict[str, int] = {}
        self.count = 0
        self._opened = False
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def open(self) -> "EventWatcher":
        """Check each log and remember its newest record; nothing is read yet."""
        self._opened = True
        for name in self.logs:
            state = log_state(name)
            if state == "missing":
                self.log(f"warning: event log '{name}' does not exist on this PC; skipped")
                continue
            if state == "disabled":
                self.log(f"warning: event log '{name}' is turned off in Windows, so it records nothing. "
                         f"To turn it on (administrator): wevtutil sl \"{name}\" /e:true")
            try:
                self.last[name] = latest_record(name)
            except EventLogError as e:
                why = "needs administrator rights" if e.code == _ACCESS_DENIED else str(e)
                self.log(f"warning: cannot read event log '{name}' ({why}); skipped")
        return self

    def start(self) -> "EventWatcher":
        if not self._opened:
            self.open()
        self._thread = threading.Thread(target=self._run, daemon=True, name="bustap-events")
        self._thread.start()
        return self

    @property
    def active(self) -> List[str]:
        return list(self.last)

    def poll(self) -> int:
        batch: List[dict] = []
        for name, after in list(self.last.items()):
            try:
                evs = new_events(name, after)
            except EventLogError as e:
                self.log(f"warning: event log '{name}': {e}")
                continue
            if evs:
                self.last[name] = max(e["record"] for e in evs)
                batch += evs
        batch.sort(key=lambda e: e["ts"])
        for e in batch:
            self.sink(e)
        self.count += len(batch)
        return len(batch)

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            self.poll()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=10)
        self.poll()      # events logged in the last instant before stop
