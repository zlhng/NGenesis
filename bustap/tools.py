"""Locating and running the external tools BusTap orchestrates."""
from __future__ import annotations

import ctypes
import os
import shutil
import subprocess
import sys
from typing import Dict, List, Optional

IS_WIN = sys.platform.startswith("win")

_PF = os.environ.get("ProgramFiles", r"C:\Program Files")
_PF86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
_HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# name -> (purpose, required, extra search dirs)
TOOLS: Dict[str, tuple] = {
    "dumpcap":    ("Ethernet/USB capture", True,  [rf"{_PF}\Wireshark"]),
    "tshark":     ("decoded export",       False, [rf"{_PF}\Wireshark"]),
    "mergecap":   ("merged timeline",      False, [rf"{_PF}\Wireshark"]),
    "editcap":    ("pcap conversion",      False, [rf"{_PF}\Wireshark"]),
    "USBPcapCMD": ("USB capture helper",   False, [rf"{_PF}\USBPcap"]),
    "setupc":     ("com0com pairs",        False, [rf"{_PF86}\com0com", rf"{_PF}\com0com"]),
    "hub4com":    ("serial tap backend",   False, [os.path.join(_HERE, "tools", "hub4com"),
                                                   rf"{_PF86}\hub4com", rf"{_PF}\hub4com"]),
    "VBoxManage": ("VM serial setup",      False, [rf"{_PF}\Oracle\VirtualBox"]),
    "Wireshark":  ("open captures (GUI)",  False, [rf"{_PF}\Wireshark"]),
}

SERVICES = {"npcap": "Npcap packet driver", "USBPcap": "USBPcap filter driver"}


def find(name: str) -> Optional[str]:
    env = os.environ.get(f"BUSTAP_{name.upper()}")
    if env and os.path.exists(env):
        return env
    hit = shutil.which(name)
    if hit:
        return hit
    for d in TOOLS.get(name, ("", False, []))[2]:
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


def list_com_ports() -> List[dict]:
    try:
        from serial.tools import list_ports
    except ImportError:
        return []
    return [{"device": p.device, "description": p.description, "hwid": p.hwid}
            for p in list_ports.comports()]
