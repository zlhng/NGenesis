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


# installer kind -> (filename patterns, what it gives)
PREREQS: Dict[str, Tuple[Tuple[str, ...], str]] = {
    "npcap":     (("npcap*.exe",), "Ethernet capture driver"),
    "usbpcap":   (("usbpcap*.exe",), "USB capture driver (reboot after install)"),
    "com0com":   (("setup_com0com*.exe", "com0com*.exe"), "virtual COM pairs (bridge mode)"),
    "wireshark": (("wireshark*.exe",), "dumpcap/tshark (not needed when bundled)"),
    "pyserial":  (("pyserial-*.whl",), "serial I/O library"),
}


def prereq_dirs() -> List[str]:
    """prereqs\\ in a portable package, offline\\ in a repo checkout."""
    return [d for d in (os.path.join(_HERE, "prereqs"), os.path.join(_HERE, "offline")) if os.path.isdir(d)]


def prereq_installers(dirs: Optional[List[str]] = None) -> Dict[str, str]:
    """kind -> newest installer file found (highest name wins)."""
    import fnmatch
    found: Dict[str, str] = {}
    for d in prereq_dirs() if dirs is None else dirs:
        for f in sorted(os.listdir(d)):
            for kind, (pats, _) in PREREQS.items():
                if any(fnmatch.fnmatch(f.lower(), p) for p in pats):
                    found[kind] = os.path.join(d, f)
    return found


def prereq_present(kind: str) -> bool:
    if kind == "npcap":
        return service_state("npcap") not in ("not installed", "n/a (not Windows)")
    if kind == "usbpcap":
        return service_state("USBPcap") not in ("not installed", "n/a (not Windows)")
    if kind == "com0com":
        return bool(find("setupc"))
    if kind == "wireshark":
        return bool(find("dumpcap"))
    if kind == "pyserial":
        try:
            import serial  # noqa: F401
            return True
        except ImportError:
            return False
    return False


def install_prereq(kind: str, path: str) -> int:
    """Run one installer and wait. Drivers get a UAC prompt; returns the exit code."""
    if kind == "pyserial":
        return subprocess.run([sys.executable, "-m", "pip", "install", "--no-index", path]).returncode
    if not IS_WIN:
        raise SystemExit("installers are Windows programs")
    if is_admin():
        return subprocess.run([path]).returncode
    ps = (f"$p = Start-Process -FilePath '{path.replace(chr(39), chr(39) * 2)}' -Verb RunAs -Wait -PassThru; "
          "exit $p.ExitCode")
    return subprocess.run(["powershell", "-NoProfile", "-Command", ps]).returncode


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


_DLL_NOT_FOUND = (0xC0000135, -1073741515)        # STATUS_DLL_NOT_FOUND


def capture_problem() -> str:
    """Why no Ethernet interface can be listed, in words a user can act on ('' when it is fine)."""
    exe = find("dumpcap")
    if not exe:
        return "dumpcap not found: Wireshark is neither bundled nor installed (see Setup)"
    try:
        r = run([exe, "-D"], check=False)
    except OSError as e:
        return f"dumpcap cannot run: {e}"
    text = (r.stdout + r.stderr).strip()
    if r.returncode in _DLL_NOT_FOUND:
        return (f"dumpcap cannot start: a DLL is missing (usually the Visual C++ runtime). "
                f"Install vc_redist.x64, or use a package rebuilt with it bundled. [{exe}]")
    if any(k == "eth" for _n, _l, k in parse_interfaces(r.stdout)):
        return ""
    npcap = service_state("npcap")
    low = text.lower()
    if npcap == "not installed" or "wpcap" in low or ("npcap" in low and "not" in low):
        return "Npcap is not installed: Setup tab -> Install prerequisites (needs admin)"
    if npcap not in ("running", "n/a (not Windows)"):
        return f"Npcap service is {npcap}: Setup tab -> Start Npcap/USBPcap services (needs admin)"
    return f"dumpcap lists no network interface (exit {r.returncode}): {text or 'no output'}"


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
