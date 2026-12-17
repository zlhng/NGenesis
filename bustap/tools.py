"""Locating and running the external tools BusTap orchestrates."""
from __future__ import annotations

import ctypes
import os
import re
import shutil
import subprocess
import sys
from typing import Dict, List, Optional, Tuple

IS_WIN = sys.platform.startswith("win")

_PF = os.environ.get("ProgramFiles", r"C:\Program Files")
_PF86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
_HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_WS = [os.path.join(_HERE, "wireshark"), rf"{_PF}\Wireshark"]   # portable package copy first

# name -> (purpose, required, extra search dirs)
TOOLS: Dict[str, tuple] = {
    "dumpcap":    ("Ethernet/USB capture", True,  _WS),
    "tshark":     ("decoded export",       False, _WS),
    "mergecap":   ("merged timeline",      False, _WS),
    "editcap":    ("pcap conversion",      False, _WS),
    "USBPcapCMD": ("USB capture helper",   False, [rf"{_PF}\USBPcap"] + [os.path.join(d, "extcap") for d in _WS]),
    "setupc":     ("com0com pairs",        False, [rf"{_PF86}\com0com", rf"{_PF}\com0com"]),
    "hub4com":    ("serial tap backend",   False, [os.path.join(_HERE, "tools", "hub4com"),
                                                   rf"{_PF86}\hub4com", rf"{_PF}\hub4com"]),
    "VBoxManage": ("VM serial setup",      False, [rf"{_PF}\Oracle\VirtualBox"]),
    "Wireshark":  ("open captures (GUI)",  False, _WS),
}

SERVICES = {"npcap": "Npcap packet driver", "USBPcap": "USBPcap filter driver"}


def find(name: str) -> Optional[str]:
    env = os.environ.get(f"BUSTAP_{name.upper()}")
    if env and os.path.exists(env):
        return env
    dirs = TOOLS.get(name, ("", False, []))[2]
    bundled = [d for d in dirs if os.path.abspath(d).startswith(_HERE + os.sep)]
    # a portable package's own copy wins over PATH, then PATH, then default install dirs
    for d in bundled + [None] + [d for d in dirs if d not in bundled]:
        if d is None:
            hit = shutil.which(name)
            if hit:
                return hit
            continue
        for ext in ("", ".exe"):
            p = os.path.join(d, name + ext)
            if os.path.isfile(p):
                return p
    return None


def need(name: str) -> str:
    p = find(name)
    if not p:
        purpose = TOOLS.get(name, ("",))[0]
        raise SystemExit(f"error: '{name}' not found ({purpose}). Run 'bustap doctor', "
                         f"install it, or set BUSTAP_{name.upper()} to its full path.")
    return p


def run(args: List[str], check: bool = True, cwd: Optional[str] = None) -> subprocess.CompletedProcess:
    r = subprocess.run(args, capture_output=True, text=True, cwd=cwd)
    if check and r.returncode != 0:
        raise SystemExit(f"error: {' '.join(args)}\n{r.stdout}{r.stderr}")
    return r


def is_admin() -> bool:
    if IS_WIN:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0 if hasattr(os, "geteuid") else False


def service_state(name: str) -> str:
    if not IS_WIN:
        return "n/a (not Windows)"
    r = subprocess.run(["sc", "query", name], capture_output=True, text=True)
    if r.returncode != 0:
        return "not installed"
    for line in r.stdout.splitlines():
        if "STATE" in line:
            return line.split()[-1].lower()
    return "unknown"


def service_start(name: str) -> str:
    r = subprocess.run(["sc", "start", name], capture_output=True, text=True)
    return (r.stdout + r.stderr).strip()


def list_capture_interfaces() -> List[tuple]:
    """[(capture name, label, 'eth'|'usb')] from tshark -D (lists extcap/USBPcap) or dumpcap -D."""
    exe = find("tshark") or find("dumpcap")
    if not exe:
        return []
    found = parse_interfaces(run([exe, "-D"], check=False).stdout)
    if not any(k == "usb" for _n, _l, k in found):
        found += usbpcap_interfaces()      # Wireshark has no USBPcap extcap: ask USBPcapCMD
    return found


def usbpcap_interfaces() -> List[tuple]:
    """USB root hubs straight from USBPcapCMD, whatever Wireshark's extcap folder holds."""
    exe = find("USBPcapCMD")
    if not exe:
        return []
    try:
        out = run([exe, "--extcap-interfaces"], check=False).stdout
    except OSError:
        return []
    return [(v, f"{d}   [{v}]", "usb")
            for v, d in re.findall(r"interface \{value=([^}]*)\}\{display=([^}]*)\}", out)]


def tshark_usb_interfaces() -> List[str]:
    """USB interfaces tshark itself can capture (needs USBPcapCMD in Wireshark's extcap)."""
    exe = find("tshark")
    if not exe:
        return []
    return [n for n, _l, k in parse_interfaces(run([exe, "-D"], check=False).stdout) if k == "usb"]


_EXTCAP = ("ciscodump", "dpauxmon", "etwdump", "randpkt", "sdjournal", "sshdump", "udpdump",
           "wifidump", "androiddump")


def parse_interfaces(text: str) -> List[tuple]:
    res = []
    for line in text.splitlines():
        m = re.match(r"\s*\d+\.\s+(\S+)(?:\s+\((.*)\))?", line)
        if not m:
            continue
        name, desc = m.group(1), m.group(2) or ""
        low = name.lower()
        kind = "usb" if "usbpcap" in low else ("other" if low.startswith(_EXTCAP) else "eth")
        res.append((name, f"{desc or name}   [{name}]", kind))
    return res


def friendly(label: str) -> str:
    """'Ethernet 2   [\\Device\\NPF_{...}]' -> 'Ethernet 2'."""
    return label.split("   [")[0]


def resolve_ifaces(wanted: List[str], kind: str,
                   available: Optional[List[tuple]] = None) -> List[Tuple[str, str]]:
    """[(capture name, friendly name)]; 'all' expands to every interface of that kind
    (Ethernet: loopback left out). Friendly names are looked up for given names too."""
    if not wanted:
        return []
    if available is None:
        available = list_capture_interfaces() if (find("tshark") or find("dumpcap")) else []
    names = {n: friendly(label) for n, label, _k in available}
    out = [w for w in wanted if w.lower() != "all"]
    if len(out) < len(wanted):
        hits = [n for n, label, k in available if k == kind
                and not (kind == "eth" and "loopback" in (n + label).lower())]
        if not hits:
            raise SystemExit(f"error: no {kind} capture interfaces found (dumpcap/tshark -D). "
                             "Run 'bustap doctor'.")
        out += [h for h in hits if h not in out]
    return [(n, names.get(n, n)) for n in out]


def list_com_ports() -> List[dict]:
    try:
        from serial.tools import list_ports
    except ImportError:
        return []
    return [{"device": p.device, "description": p.description, "hwid": p.hwid}
            for p in list_ports.comports()]
