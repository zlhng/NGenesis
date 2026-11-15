"""bustap command line."""
from __future__ import annotations

import _thread
import argparse
import json
import os
import sys
import threading
import time

from . import __version__, tools

# Set to "1" by a front end (the GUI) that drives this process through a piped stdin:
# a line "q" (or EOF) stops the command, any other line is a capture marker.
CONTROL_ENV = "BUSTAP_CONTROL_STDIN"


def stdin_controlled() -> bool:
    return os.environ.get(CONTROL_ENV) == "1"


def _stdin_lines():
    """Lines from a piped stdin, read with os.read so no buffer lock is held at exit."""
    fd, buf = sys.stdin.fileno(), b""
    while True:
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            return
        if not chunk:
            return
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            yield line.decode("utf-8", errors="replace").strip()


def _is_quit(line: str) -> bool:
    return line.lower() in ("q", "quit", "exit")


def _stop_on_stdin() -> None:
    """Front-end control: 'q' or EOF on stdin interrupts the running command."""
    def loop():
        for line in _stdin_lines():
            if _is_quit(line):
                break
        _thread.interrupt_main()
    threading.Thread(target=loop, daemon=True).start()


# ---------------------------------------------------------------- doctor / list

def cmd_doctor(a) -> int:
    rows = []
    for name, (purpose, required, _) in tools.TOOLS.items():
        p = tools.find(name)
        rows.append({"item": name, "purpose": purpose, "required": required,
                     "ok": bool(p), "detail": p or "not found"})
    for svc, purpose in tools.SERVICES.items():
        st = tools.service_state(svc)
        rows.append({"item": f"service:{svc}", "purpose": purpose, "required": svc == "npcap",
                     "ok": st == "running", "detail": st})
    try:
        import serial  # noqa: F401
        rows.append({"item": "pyserial", "purpose": "serial I/O", "required": True, "ok": True,
                     "detail": serial.__version__})
    except ImportError:
        rows.append({"item": "pyserial", "purpose": "serial I/O", "required": True, "ok": False,
                     "detail": "pip install pyserial"})
    rows.append({"item": "admin", "purpose": "connect, USB capture", "required": False,
                 "ok": tools.is_admin(), "detail": "elevated" if tools.is_admin() else "not elevated"})
    if a.json:
        print(json.dumps(rows, indent=2))
    else:
        for r in rows:
            mark = "OK  " if r["ok"] else ("MISS" if r["required"] else "--  ")
            print(f"[{mark}] {r['item']:<16} {r['purpose']:<22} {r['detail']}")
    return 0 if all(r["ok"] for r in rows if r["required"]) else 1


def cmd_list(a) -> int:
    what = set(a.what.split(","))
    if "ifaces" in what:
        print("== capture interfaces (dumpcap -D)")
        exe = tools.find("dumpcap")
        print(tools.run([exe, "-D"], check=False).stdout if exe else "dumpcap not found")
    if "com" in what:
        print("== COM ports")
        for p in tools.list_com_ports():
            print(f"  {p['device']:<10} {p['description']}  [{p['hwid']}]")
        if tools.find("setupc"):
            from .connect import com0com_list
            print("== com0com pairs")
            print(com0com_list())
    if "vms" in what and tools.find("VBoxManage"):
        from .connect import vbox_list
        print("== VirtualBox VMs")
        print(vbox_list())
    return 0


def cmd_service(a) -> int:
    for svc in tools.SERVICES:
        if a.action == "start":
            print(f"{svc}: {tools.service_start(svc)}")
        print(f"{svc}: {tools.service_state(svc)}")
    return 0


# ---------------------------------------------------------------- connect

def cmd_connect(a) -> int:
    from . import connect as c
    if a.target == "com0com":
        if a.remove is not None:
            print(c.com0com_remove(a.remove))
        elif a.pair:
            x, y = a.pair.split(",")
            print(c.com0com_pair(x.strip(), y.strip(), not a.no_emu_baud))
        else:
            print(c.com0com_list())
    elif a.target == "vm":
        target = a.port if a.mode == "tcpserver" else a.address
        print(c.vbox_uart(a.vm, a.uart, a.mode, target or ""))
        print(f"{a.vm} UART{a.uart} -> {a.mode} {target or ''}")
    elif a.target == "ip":
        print(c.ip_alias(a.nic, a.ip, a.remove))
    return 0


# ---------------------------------------------------------------- capture & partition

def cmd_capture(a) -> int:
    from .session import Session, SerialSpec
    if not (a.eth or a.usb or a.serial):
        raise SystemExit("error: give at least one --eth, --usb or --serial source")
    s = Session(a.out, a.name)
    s.start()
    try:
        for i in a.eth or []:
            s.add_dumpcap(i, "eth", a.rotate_sec, a.rotate_mb)
        for i in a.usb or []:
            s.add_dumpcap(i, "usb", a.rotate_sec, a.rotate_mb)
        for spec in a.serial or []:
            sp = SerialSpec(spec)
            if a.serial_backend == "hub4com":
                if not a.hub_mon:
                    raise SystemExit("error: --serial-backend hub4com needs --hub-mon")
                s.add_serial_hub4com(sp, a.hub_mon, a.gap_ms, a.rotate_sec, a.rotate_mb, not a.quiet)
            else:
                s.add_serial_bridge(sp, a.gap_ms, a.rotate_sec, a.rotate_mb, not a.quiet)
        s.save()
    except BaseException:
        s.stop()
        raise
    print(f"capturing -> {s.dir}")
    print("type a label + Enter to drop a marker, 'q' + Enter or Ctrl+C to stop")
    stop = threading.Event()

    controlled = stdin_controlled()

    def stdin_loop():
        for line in (_stdin_lines() if controlled else sys.stdin):
            line = line.strip()
            if _is_quit(line):
                stop.set()
                return
            if line:
                s.mark(line)
                print(f"marker '{line}'")
        if controlled:          # the front end went away
            stop.set()
    if sys.stdin and (controlled or sys.stdin.isatty()):
        threading.Thread(target=stdin_loop, daemon=True).start()
    try:
        end = time.time() + a.duration if a.duration else None
        while not stop.is_set() and (end is None or time.time() < end):
            time.sleep(0.2)
            dead = [p for p in s.procs if p.poll() is not None]
            if dead:
                err = dead[0].stderr.read().decode(errors="replace") if dead[0].stderr else ""
                print(f"error: a capture process exited: {err.strip()[:500]}", file=sys.stderr)
                break
    except KeyboardInterrupt:
        pass
    s.stop()
    print(f"stopped. files: {', '.join(s.meta['files']) or '(none)'}")
    return 0


def cmd_mark(a) -> int:
    from .session import add_marker
    m = add_marker(a.session, a.label)
    print(f"marker '{m['label']}' at {m['iso']}")
    return 0


def cmd_split(a) -> int:
    from .session import split_session
    for f in split_session(a.session, a.every_sec):
        print(f)
    return 0


def cmd_slice(a) -> int:
    from .session import slice_session
    slice_session(a.session, a.frm, a.to)
    return 0


# ---------------------------------------------------------------- replay / export / simulate

def cmd_replay(a) -> int:
    from . import replay
    if a.kind == "serial":
        st = replay.replay_serial(a.capture, a.port, a.baud, a.dir, a.speed, a.iface, a.reply_timeout)
    else:
        st = replay.replay_tcp(a.capture, a.server_port, a.to, a.speed, a.server_ip, a.reply_timeout)
    return 0 if st.get("mismatch", 0) == 0 else 2


def _capture_files(path: str):
    from .session import list_captures
    if os.path.isdir(path):
        return [os.path.join(path, f) for f in list_captures(path)]
    return [path]


def cmd_export(a) -> int:
    from .export import export_file, merge
    files = _capture_files(a.path)
    out_dir = a.out or (os.path.join(a.path, "exports") if os.path.isdir(a.path)
                        else os.path.join(os.path.dirname(os.path.abspath(a.path)), "exports"))
    for fmt in a.format.split(","):
        for f in files:
            print(export_file(f, fmt.strip(), out_dir, a.decode))
    if a.merge:
        print(merge(files, os.path.join(out_dir, "merged.pcapng")))
    return 0


def cmd_simulate(a) -> int:
    from . import simulate as sim
    if a.learn:
        rules = sim.learn(a.learn, a.server_port, a.iface)
        print(f"learned {len(rules['rules'])} request/reply rules from {a.learn}")
    elif a.rules:
        rules = sim.load_rules(a.rules)
    else:
        rules = {"rules": []}
    if a.save_rules:
        with open(a.save_rules, "w", encoding="utf-8") as f:
            json.dump(rules, f, indent=2)
        print(f"rules saved to {a.save_rules}")
    if not (a.serial or a.listen or a.connect):
        if a.save_rules:
            return 0
        raise SystemExit("error: give --serial PORT, --listen HOST:PORT or --connect HOST:PORT")
    if not (rules["rules"] or a.handler or rules.get("default_reply")):
        print("warning: no rules and no handler, the device will never answer", file=sys.stderr)
    dev = sim.Device(rules, a.handler)
    s = sim.Simulator(dev, sim.gap_for(a.baud if a.serial else None, a.gap_ms), a.record,
                      a.serial or a.listen or a.connect)
    try:
        if a.serial:
            s.serve_serial(a.serial, a.baud)
        elif a.listen:
            s.serve_tcp_listen(a.listen)
        else:
            s.serve_tcp_connect(a.connect)
    except KeyboardInterrupt:
        pass
    finally:
        s.stop()
        print(f"stats: {s.stats}")
    return 0


def cmd_gui(a) -> int:
    from .gui import main as gui_main
    return gui_main()


# ---------------------------------------------------------------- parser

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="bustap", description=__doc__)
    p.add_argument("--version", action="version", version=f"bustap {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("doctor", help="check external tools, services, rights")
    d.add_argument("--json", action="store_true")
    d.set_defaults(fn=cmd_doctor)

    l = sub.add_parser("list", help="interfaces, COM ports, com0com pairs, VMs")
    l.add_argument("--what", default="ifaces,com,vms")
    l.set_defaults(fn=cmd_list)

    sv = sub.add_parser("service", help="Npcap/USBPcap driver service state")
    sv.add_argument("action", choices=["status", "start"], nargs="?", default="status")
    sv.set_defaults(fn=cmd_service)

    c = sub.add_parser("connect", help="com0com pairs, VM UART, IP aliases")
    cs = c.add_subparsers(dest="target", required=True)
    c1 = cs.add_parser("com0com")
    c1.add_argument("--pair", help="COM10,COM11")
    c1.add_argument("--remove", type=int, metavar="N", help="remove pair number N")
    c1.add_argument("--no-emu-baud", action="store_true")
    c2 = cs.add_parser("vm")
    c2.add_argument("--vm", required=True)
    c2.add_argument("--uart", type=int, default=1, choices=[1, 2, 3, 4])
    c2.add_argument("--mode", required=True,
                    choices=["tcpserver", "tcpclient", "server", "client", "device", "off"])
    c2.add_argument("--port", help="tcpserver port, e.g. 5555")
    c2.add_argument("--address", help=r"host:port, \\.\pipe\name or COM10")
    c3 = cs.add_parser("ip")
    c3.add_argument("--nic", required=True, help='e.g. "Ethernet 2"')
    c3.add_argument("--ip", required=True, help="192.168.0.11/24")
    c3.add_argument("--remove", action="store_true")
    c.set_defaults(fn=cmd_connect)

    cap = sub.add_parser("capture", help="record a session")
    cap.add_argument("--name", default="session")
    cap.add_argument("--out", default="sessions")
    cap.add_argument("--eth", action="append", help="dumpcap interface (name or number)")
    cap.add_argument("--usb", action="append", help=r"USBPcap interface, e.g. \\.\USBPcap1")
    cap.add_argument("--serial", action="append", help="APP_PORT:DEVICE_PORT@baud, e.g. CNCB0:COM1@115200")
    cap.add_argument("--serial-backend", choices=["bridge", "hub4com"], default="bridge")
    cap.add_argument("--hub-mon", help="hub4com monitors TXHUB=TXREAD,RXHUB=RXREAD")
    cap.add_argument("--gap-ms", type=float, help="serial frame gap (default 3.5 char times)")
    cap.add_argument("--rotate-sec", type=int, default=0)
    cap.add_argument("--rotate-mb", type=int, default=0)
    cap.add_argument("--duration", type=float, default=0, help="stop after N seconds")
    cap.add_argument("--quiet", action="store_true", help="don't print serial frames")
    cap.set_defaults(fn=cmd_capture)

    m = sub.add_parser("mark", help="add a marker to a session")
    m.add_argument("session")
    m.add_argument("label")
    m.set_defaults(fn=cmd_mark)

    sp = sub.add_parser("split", help="cut every capture into fixed windows")
    sp.add_argument("session")
    sp.add_argument("--every-sec", type=float, required=True)
    sp.set_defaults(fn=cmd_split)

    sl = sub.add_parser("slice", help="copy a window between markers/times into a sub-session")
    sl.add_argument("session")
    sl.add_argument("--from", dest="frm", help="marker label, +sec, epoch or ISO time")
    sl.add_argument("--to", help="marker label, +sec, epoch or ISO time")
    sl.set_defaults(fn=cmd_slice)

    r = sub.add_parser("replay", help="replay serial frames or TCP payloads")
    rs = r.add_subparsers(dest="kind", required=True)
    r1 = rs.add_parser("serial")
    r1.add_argument("capture")
    r1.add_argument("--port", required=True)
    r1.add_argument("--baud", type=int, default=9600)
    r1.add_argument("--dir", choices=["tx", "rx"], default="tx",
                    help="tx = act as the app, rx = act as the device")
    r1.add_argument("--iface", help="only frames of this port name")
    r2 = rs.add_parser("tcp")
    r2.add_argument("capture")
    r2.add_argument("--server-port", type=int, required=True)
    r2.add_argument("--server-ip")
    r2.add_argument("--to", required=True, help="host:port to connect to")
    for x in (r1, r2):
        x.add_argument("--speed", type=float, default=1.0)
        x.add_argument("--reply-timeout", type=float, default=1.0)
    r.set_defaults(fn=cmd_replay)

    e = sub.add_parser("export", help="CSV/JSON/hex export, merged timeline")
    e.add_argument("path", help="session folder or capture file")
    e.add_argument("--format", default="csv", help="csv,json,hex")
    e.add_argument("--decode", action="store_true", help="decode with tshark")
    e.add_argument("--merge", action="store_true", help="also write merged.pcapng (mergecap)")
    e.add_argument("--out")
    e.set_defaults(fn=cmd_export)

    s = sub.add_parser("simulate", help="act as a device")
    s.add_argument("--serial", help="port to answer on, e.g. COM11")
    s.add_argument("--baud", type=int, default=9600)
    s.add_argument("--listen", help="HOST:PORT to listen on")
    s.add_argument("--connect", help="HOST:PORT to connect to (e.g. VirtualBox tcpserver UART)")
    s.add_argument("--rules", help="rules JSON")
    s.add_argument("--learn", help="capture to learn request/reply pairs from")
    s.add_argument("--server-port", type=int, help="with --learn on a TCP capture")
    s.add_argument("--iface", help="with --learn on a serial capture: port name")
    s.add_argument("--save-rules", help="write the (learned) rules to this file")
    s.add_argument("--handler", help="Python file with handle(request: bytes) -> bytes | None")
    s.add_argument("--gap-ms", type=float)
    s.add_argument("--record", help="record simulator traffic to this pcapng")
    s.set_defaults(fn=cmd_simulate)

    g = sub.add_parser("gui", help="open the graphical front end")
    g.set_defaults(fn=cmd_gui)
    return p


def main(argv=None) -> None:
    a = build_parser().parse_args(argv)
    if stdin_controlled() and a.cmd not in ("capture", "gui"):
        _stop_on_stdin()
    try:
        code = a.fn(a) or 0
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        code = 130
    sys.exit(code)
