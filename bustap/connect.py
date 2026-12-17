"""Wiring helpers: com0com pairs, VirtualBox UART mode, IP aliases."""
from __future__ import annotations

import ipaddress
import os

from . import tools


def com0com_list() -> str:
    exe = tools.need("setupc")
    try:
        return tools.run([exe, "list"], cwd=os.path.dirname(exe)).stdout
    except OSError as e:   # WinError 740: this setupc build asks for elevation even to list
        return f"(cannot list com0com pairs: {e.strerror or e}; run as administrator)"


def com0com_pair(a: str, b: str, emulate_baud: bool = True) -> str:
    exe = tools.need("setupc")
    pa, pb = f"PortName={a}", f"PortName={b}"
    if emulate_baud:
        pa += ",EmuBR=yes"
        pb += ",EmuBR=yes"
    return tools.run([exe, "install", pa, pb], cwd=os.path.dirname(exe)).stdout


def com0com_remove(n: int) -> str:
    exe = tools.need("setupc")
    return tools.run([exe, "remove", str(n)], cwd=os.path.dirname(exe)).stdout


def vbox_list() -> str:
    return tools.run([tools.need("VBoxManage"), "list", "vms"]).stdout


def vbox_uart(vm: str, uart: int, mode: str, target: str) -> str:
    """mode: tcpserver <port> | tcpclient <host:port> | server <pipe> | client <pipe> |
    device <COMx> | off. The VM must be powered off."""
    exe = tools.need("VBoxManage")
    base = [exe, "modifyvm", vm]
    if mode == "off":
        return tools.run(base + [f"--uart{uart}", "off"]).stdout
    io = {1: ("0x3F8", "4"), 2: ("0x2F8", "3"), 3: ("0x3E8", "4"), 4: ("0x2E8", "3")}[uart]
    if mode == "device":
        umode = [target]
    elif mode in ("tcpserver", "tcpclient", "server", "client"):
        umode = [mode, target]
    else:
        raise SystemExit(f"error: unknown uart mode '{mode}'")
    return tools.run(base + [f"--uart{uart}", *io, f"--uartmode{uart}", *umode]).stdout


def ip_alias(nic: str, cidr: str, remove: bool = False) -> str:
    net = ipaddress.ip_interface(cidr)
    if remove:
        args = ["netsh", "interface", "ipv4", "delete", "address", f"name={nic}", f"addr={net.ip}"]
    else:
        args = ["netsh", "interface", "ipv4", "add", "address", f"name={nic}",
                f"addr={net.ip}", f"mask={net.netmask}"]
    return tools.run(args).stdout or "ok"
