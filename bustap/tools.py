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
    "wevtutil":   ("Windows event capture", False,
                   [os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")]),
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


# Console tools (dumpcap, tshark, USBPcapCMD, wevtutil, sc, ...) started from the GUI (pythonw, no
# console) would each open a black console window. Every helper process BusTap starts goes through
# popen()/run() so it runs without one; only Wireshark itself, opened on request, shows a window.
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_SYS32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")


def popen(args: List[str], **kw) -> subprocess.Popen:
    kw["creationflags"] = kw.get("creationflags", 0) | NO_WINDOW
    return subprocess.Popen(args, **kw)


def run_hidden(args: List[str], **kw) -> subprocess.CompletedProcess:
    kw["creationflags"] = kw.get("creationflags", 0) | NO_WINDOW
    return subprocess.run(args, **kw)


def run(args: List[str], check: bool = True, cwd: Optional[str] = None) -> subprocess.CompletedProcess:
    r = run_hidden(args, capture_output=True, text=True, cwd=cwd)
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
        return run_hidden([sys.executable, "-m", "pip", "install", "--no-index", path]).returncode
    if not IS_WIN:
        raise SystemExit("installers are Windows programs")
    if is_admin():
        return run_hidden([path]).returncode       # the installer's own setup window still shows
    ps = (f"$p = Start-Process -FilePath '{path.replace(chr(39), chr(39) * 2)}' -Verb RunAs -Wait -PassThru; "
          "exit $p.ExitCode")
    exe = os.path.join(_SYS32, "WindowsPowerShell", "v1.0", "powershell.exe")
    return run_hidden([exe if os.path.isfile(exe) else "powershell", "-NoProfile", "-Command", ps]).returncode


def service_state(name: str) -> str:
    if not IS_WIN:
        return "n/a (not Windows)"
    r = run_hidden(["sc", "query", name], capture_output=True, text=True)
    if r.returncode != 0:
        return "not installed"
    for line in r.stdout.splitlines():
        if "STATE" in line:
            return line.split()[-1].lower()
    return "unknown"


def service_start(name: str) -> str:
    r = run_hidden(["sc", "start", name], capture_output=True, text=True)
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
    """pyserial's list (Ports/Modem device classes) plus every other serial port Windows has
    running (com0com pairs, multiport cards), sorted COM1, COM2, ... COM10."""
    ports: Dict[str, dict] = {}
    try:
        from serial.tools import list_ports
        for p in list_ports.comports():
            ports[p.device.upper()] = {"device": p.device, "description": p.description, "hwid": p.hwid}
    except ImportError:
        pass
    for name, dev in serialcomm().items():
        device = name if re.fullmatch(r"COM\d+", name, re.I) else "\\\\.\\" + name   # CNCA0 -> \\.\CNCA0
        if device.upper() not in ports:
            kind = "com0com virtual port" if "com0com" in dev.lower() else "serial port"
            ports[device.upper()] = {"device": device, "description": f"{kind} ({name})", "hwid": dev}
    return sorted(ports.values(), key=_com_key)


def _com_key(p: dict) -> tuple:
    m = re.fullmatch(r"COM(\d+)", p["device"], re.I)
    return (0, int(m.group(1)), "") if m else (1, 0, p["device"].upper())


def serialcomm() -> Dict[str, str]:
    """port name -> kernel device, from HKLM\\HARDWARE\\DEVICEMAP\\SERIALCOMM (all running serial ports)."""
    if not IS_WIN:
        return {}
    import winreg
    out: Dict[str, str] = {}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DEVICEMAP\SERIALCOMM") as k:
            i = 0
            while True:
                try:
                    dev, name, _ = winreg.EnumValue(k, i)
                except OSError:
                    break
                out[str(name)] = dev
                i += 1
    except OSError:
        pass
    return out


def parse_pnputil(text: str) -> List[dict]:
    """Blocks of 'Key: value' lines from pnputil /enum-devices -> [{'Device Description': ..., ...}]."""
    devices, cur = [], {}
    for line in text.splitlines() + [""]:
        if ":" in line and not line.startswith(" "):
            k, v = line.split(":", 1)
            cur[k.strip()] = v.strip()
        elif not line.strip() and cur:
            if "Instance ID" in cur:
                devices.append(cur)
            cur = {}
    return devices


def device_problems(pnp_class: str) -> List[Tuple[str, str]]:
    """[(device description, problem)] for devices of a PnP class Windows reports a problem for.
    Uses pnputil (no admin needed; Windows 10 2004+), so empty on older Windows."""
    exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "pnputil.exe")
    if not IS_WIN or not os.path.isfile(exe):
        return []
    try:
        out = run([exe, "/enum-devices", "/class", pnp_class], check=False).stdout
    except OSError:
        return []
    return [(d.get("Device Description", d["Instance ID"]), d["Problem Code"])
            for d in parse_pnputil(out) if d.get("Problem Code")]


def com0com_problem() -> str:
    """Why com0com gives no virtual COM ports ('' when its devices are fine or it is not installed)."""
    probs = device_problems("CNCPorts")
    if not probs:
        return ""
    code = probs[0][1]
    if code.startswith("52"):
        return ("com0com is installed but Windows blocks its driver as unsigned (problem code 52), "
                "so it has no virtual COM ports. Windows only loads it with Secure Boot off and test "
                "signing on. Direct COM capture (listen / Y-cable tap) does not need com0com.")
    return f"com0com devices report a problem ({code}); reinstall com0com (Setup -> Install prerequisites)"
