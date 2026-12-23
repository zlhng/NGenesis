"""End-to-end tests that need no hardware: pyserial socket:// ports and local TCP stand in
for COM ports and devices. Run: python -m unittest discover -s tests -v"""
import datetime as dt
import json
import os
import re
import socket
import struct
import sys
import tempfile
import threading
import time
import types
import shutil
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import subprocess  # noqa: E402

from bustap import export, netparse, replay, session, simulate, tools  # noqa: E402
from bustap.pcapng import (DIR_INBOUND, DIR_OUTBOUND, LINKTYPE_ETHERNET, LINKTYPE_USER0,  # noqa: E402
                           Interface, PcapngWriter, copy_window, merge_files, read_interfaces,
                           read_packets, split_by_time)
from bustap.serialio import Framer, TimeOrder  # noqa: E402

# socket:// test ports hand bytes over one at a time, so a busy machine can pause inside a
# frame for a few ms (real COM ports report all waiting bytes); keep test frame gaps wide.
GAP_MS = 30
REQ, REP = bytes.fromhex("01 03 00 00 00 01 84 0a"), bytes.fromhex("01 03 02 00 2a 38 5b")


def serial_capture(path, t0=1_700_000_000.0, n=5):
    with PcapngWriter(path, [Interface(LINKTYPE_USER0, name="COM1")]) as w:
        for i in range(n):
            w.write(0, t0 + i * 0.1, REQ, DIR_OUTBOUND)
            w.write(0, t0 + i * 0.1 + 0.01, REP, DIR_INBOUND)


def eth_tcp_packet(src_port, dst_port, seq, payload, src="10.0.0.2", dst="10.0.0.11"):
    tcp = struct.pack("!HHIIBBHHH", src_port, dst_port, seq, 0, 5 << 4, 0x18, 65535, 0, 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0,
                     socket.inet_aton(src), socket.inet_aton(dst)) + tcp
    return b"\x00" * 6 + b"\x11" * 6 + b"\x08\x00" + ip


def tcp_capture(path, t0=1_700_000_000.0):
    with PcapngWriter(path, [Interface(LINKTYPE_ETHERNET, name="eth0")]) as w:
        w.write(0, t0, eth_tcp_packet(50000, 502, 1, b"PING\r\n"))
        w.write(0, t0 + 0.001, eth_tcp_packet(50000, 502, 1, b"PING\r\n"))   # retransmission
        w.write(0, t0 + 0.01, eth_tcp_packet(502, 50000, 9, b"PONG\r\n", "10.0.0.11", "10.0.0.2"))
        w.write(0, t0 + 0.1, eth_tcp_packet(50000, 502, 7, b"STAT?\r\n"))
        w.write(0, t0 + 0.11, eth_tcp_packet(502, 50000, 15, b"READY\r\n", "10.0.0.11", "10.0.0.2"))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class PcapngTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_roundtrip_direction_and_names(self):
        f = os.path.join(self.tmp, "a.pcapng")
        serial_capture(f)
        pk = list(read_packets(f))
        self.assertEqual(len(pk), 10)
        self.assertEqual(pk[0].data, REQ)
        self.assertEqual(pk[0].dir_label, "TX")
        self.assertEqual(pk[1].dir_label, "RX")
        self.assertEqual(pk[0].if_name, "COM1")
        self.assertAlmostEqual(pk[1].ts - pk[0].ts, 0.01, places=5)
        self.assertEqual(read_interfaces(f)[0].linktype, LINKTYPE_USER0)

    def test_window_and_split(self):
        f = os.path.join(self.tmp, "a.pcapng")
        serial_capture(f)
        t0 = 1_700_000_000.0
        out = os.path.join(self.tmp, "w.pcapng")
        self.assertEqual(copy_window(f, out, t0 + 0.1, t0 + 0.3), 4)
        parts = split_by_time(f, os.path.join(self.tmp, "s"), 0.2)
        self.assertEqual(len(parts), 3)
        self.assertEqual(sum(len(list(read_packets(p))) for p in parts), 10)

    def test_framer_gap(self):
        got = []
        fr = Framer(DIR_OUTBOUND, 0.01, lambda t, d, b: got.append(b))
        fr.feed(b"ab", 0.0)
        fr.feed(b"cd", 0.005)
        fr.feed(b"ef", 0.02)
        fr.flush()
        self.assertEqual(got, [b"abcd", b"ef"])


class TimeOrderTests(unittest.TestCase):
    def test_reply_emitted_first_is_still_written_after_its_request(self):
        got = []
        order = TimeOrder(lambda ts, d, data: got.append((ts, d, data)))
        tx, rx = order.framer(DIR_OUTBOUND, 0.005), order.framer(DIR_INBOUND, 0.005)
        tx.feed(b"req", now=1.000)
        rx.feed(b"rep", now=1.001)
        rx.tick(now=1.100)                       # the reply's gap is noticed first
        self.assertEqual(got, [])                # held: the request is still buffered
        tx.tick(now=1.100)
        self.assertEqual(got, [(1.000, DIR_OUTBOUND, b"req"), (1.001, DIR_INBOUND, b"rep")])


class NetTests(unittest.TestCase):
    def test_conversation_and_export(self):
        tmp = tempfile.mkdtemp()
        f = os.path.join(tmp, "eth.pcapng")
        tcp_capture(f)
        conv = netparse.conversation(f, 502)
        self.assertEqual([c[2] for c in conv], [b"PING\r\n", b"PONG\r\n", b"STAT?\r\n", b"READY\r\n"])
        out = export.export_file(f, "csv", os.path.join(tmp, "x"))
        text = open(out).read()
        self.assertIn("10.0.0.11", text)
        self.assertIn("PONG", text)
        self.assertTrue(os.path.exists(export.export_file(f, "hex", os.path.join(tmp, "x"))))
        js = json.load(open(export.export_file(f, "json", os.path.join(tmp, "x"))))
        self.assertEqual(js[0]["dport"], 502)


class SimulateReplayTests(unittest.TestCase):
    def _start_sim(self, rules, gap_ms=5):
        port = free_port()
        sim = simulate.Simulator(simulate.Device(rules), gap_ms, log=lambda *_: None)
        ready = threading.Event()
        threading.Thread(target=sim.serve_tcp_listen, args=(f"127.0.0.1:{port}", ready),
                         daemon=True).start()
        ready.wait(2)
        return sim, port

    def test_learn_serial_then_replay_against_sim(self):
        tmp = tempfile.mkdtemp()
        f = os.path.join(tmp, "s.pcapng")
        serial_capture(f)
        rules = simulate.learn(f)
        self.assertEqual(len(rules["rules"]), 1)
        sim, port = self._start_sim(rules)
        st = replay.replay_serial(f, f"socket://127.0.0.1:{port}", 115200, speed=2.0,
                                  reply_timeout=0.3)
        sim.stop()
        self.assertEqual(st["match"], 5)
        self.assertEqual(st["mismatch"], 0)

    def test_learn_tcp_then_replay_tcp(self):
        tmp = tempfile.mkdtemp()
        f = os.path.join(tmp, "eth.pcapng")
        tcp_capture(f)
        rules = simulate.learn(f, server_port=502)
        sim, port = self._start_sim(rules)
        st = replay.replay_tcp(f, 502, f"127.0.0.1:{port}", reply_timeout=0.3)
        sim.stop()
        self.assertEqual((st["match"], st["mismatch"]), (2, 0))

    def test_rules_regex_prefix_cycle_and_handler(self):
        tmp = tempfile.mkdtemp()
        h = os.path.join(tmp, "h.py")
        open(h, "w").write("def handle(req):\n    return b'H' if req == b'X' else None\n")
        dev = simulate.Device({"rules": [
            {"match": {"regex": "^PING"}, "reply": {"text": "PONG"}},
            {"match": {"prefix_hex": "AA 55"}, "replies": [{"hex": "01"}, {"hex": "02"}]},
        ], "default_reply": {"text": "?"}}, h)
        self.assertEqual(dev.respond(b"PING\r\n")[0], b"PONG")
        self.assertEqual([dev.respond(b"\xaa\x55\x00")[0] for _ in range(3)], [b"\x01", b"\x02", b"\x01"])
        self.assertEqual(dev.respond(b"X")[0], b"H")
        self.assertEqual(dev.respond(b"zzz")[0], b"?")


class BridgeCaptureTests(unittest.TestCase):
    """App and device are TCP servers reached through socket:// 'COM ports'."""

    def test_session_serial_bridge_markers_slice(self):
        app_port, dev_port = free_port(), free_port()
        app_srv, dev_srv = socket.socket(), socket.socket()
        for s, p in ((app_srv, app_port), (dev_srv, dev_port)):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("127.0.0.1", p))
            s.listen(1)

        def device():
            c, _ = dev_srv.accept()
            buf = b""
            while True:
                d = c.recv(100)
                if not d:
                    return
                buf += d
                while len(buf) >= len(REQ):          # answer each complete request
                    buf = buf[len(REQ):]
                    c.sendall(REP)

        threading.Thread(target=device, daemon=True).start()
        tmp = tempfile.mkdtemp()
        s = session.Session(tmp, "bridge test")
        s.start()
        spec = session.SerialSpec(f"socket://127.0.0.1:{app_port}:socket://127.0.0.1:{dev_port}@115200")
        s.add_serial_bridge(spec, GAP_MS, 0, 0, echo=False)
        app_conn, _ = app_srv.accept()
        app_conn.settimeout(1)
        replies = []
        for i in range(3):
            if i == 1:
                s.mark("middle")
            app_conn.sendall(REQ)
            got = b""
            while len(got) < len(REP):
                got += app_conn.recv(100)
            replies.append(got)
            time.sleep(0.1)
        s.mark("end")
        s.stop()
        app_conn.close()
        self.assertEqual(replies, [REP] * 3)
        files = session.list_captures(s.dir)
        self.assertEqual(len(files), 1)
        pk = list(read_packets(os.path.join(s.dir, files[0])))
        self.assertEqual([p.dir_label for p in pk], ["TX", "RX"] * 3)
        out = session.slice_session(s.dir, "middle", "end")
        self.assertEqual(len(list(read_packets(os.path.join(out, files[0])))), 4)
        self.assertEqual(json.load(open(os.path.join(s.dir, "session.json")))["sources"][0]["kind"], "serial")


def line_server():
    """A TCP server standing in for one serial line; returns (port, accepted-connection getter)."""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    box = []
    t = threading.Thread(target=lambda: box.append(srv.accept()[0]), daemon=True)
    t.start()

    def conn():
        t.join(2)
        time.sleep(0.2)     # pyserial flushes input while it opens the port: don't send before
        return box[0]
    return srv.getsockname()[1], conn


class NoWindowTests(unittest.TestCase):
    """Helper programs (dumpcap, tshark, wevtutil, ...) must start without a console window,
    or the GUI (pythonw) flashes one black window per program."""

    def test_helpers_add_no_window_flag(self):
        with mock.patch.object(tools.subprocess, "run",
                               return_value=subprocess.CompletedProcess([], 0, "", "")) as r:
            tools.run(["x"], check=False)
            self.assertEqual(r.call_args.kwargs["creationflags"] & tools.NO_WINDOW, tools.NO_WINDOW)
        with mock.patch.object(tools.subprocess, "Popen") as p:
            tools.popen(["x"], creationflags=0x200)
            self.assertEqual(p.call_args.kwargs["creationflags"], 0x200 | tools.NO_WINDOW)

    def test_no_module_starts_programs_directly(self):
        pkg = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bustap")
        bad = []
        for name in sorted(os.listdir(pkg)):
            if not name.endswith(".py") or name == "tools.py":
                continue
            with open(os.path.join(pkg, name), encoding="utf-8") as fh:
                for n, text in enumerate(fh, 1):
                    if re.search(r"subprocess\.(run|Popen|call|check_output|check_call)\(", text) and \
                            "xdg-open" not in text and "[ws, path]" not in text:   # opening Wireshark: wanted
                        bad.append(f"{name}:{n}: {text.strip()}")
        self.assertEqual(bad, [], "use tools.run / tools.popen / tools.run_hidden")


class ComLikeInterfaceTests(unittest.TestCase):
    """COM ports listed and picked like Ethernet interfaces: --com all, GUI [COM] rows + All COM."""

    def test_com_all_expands_like_eth_all(self):
        with mock.patch.object(tools, "list_com_ports", return_value=[{"device": "COM3"}, {"device": "COM5"}]):
            specs = session.com_specs(["all@115200", "COM5@9600", "COM7"])
        self.assertEqual([(c.name, c.baud) for c in specs], [("COM3", 115200), ("COM5", 115200), ("COM7", 9600)])
        with mock.patch.object(tools, "list_com_ports", return_value=[]):
            with self.assertRaises(SystemExit):
                session.com_specs(["all"])

    def test_gui_lists_and_captures_com_like_an_interface(self):
        try:
            import tkinter
            tkinter.Tk().destroy()
        except Exception:
            self.skipTest("tkinter/display not available")
        from bustap.gui import App
        port, conn = line_server()
        url = f"socket://127.0.0.1:{port}"
        tmp = tempfile.mkdtemp()
        with mock.patch.object(tools, "list_capture_interfaces",
                               return_value=[("\\Device\\NPF_{A}", "Wi-Fi   [\\Device\\NPF_{A}]", "eth")]), \
             mock.patch.object(tools, "list_com_ports",
                               return_value=[{"device": url, "description": "test line", "hwid": ""}]), \
             mock.patch.object(tools, "capture_problem", return_value=""), \
             mock.patch.object(tools, "com0com_problem", return_value=""):
            app = App()
            try:
                def pump(until, secs=5):
                    end = time.time() + secs
                    while not until() and time.time() < end:
                        app.update()
                        time.sleep(0.02)
                app.sessions_root.set(tmp)
                app.cap_one.set(False)
                app.cap_echo.set(False)
                app._refresh_ifaces()
                pump(lambda: app.iface_list.size() == 2)
                self.assertTrue(app.iface_list.get(1).startswith("[COM] " + url))
                app._select_kind("com")
                self.assertEqual(app.iface_list.curselection(), (1,))
                app.com_baud.set("115200")
                app._start_capture()
                d = app.capture_session.dir
                line = conn()
                line.sendall(REP)
                pump(lambda: False, 0.4)
                app._stop_capture()
                meta = os.path.join(d, "session.json")
                pump(lambda: not app.cap_stopping, 15)
                with open(meta) as fh:
                    self.assertIsNotNone(json.load(fh).get("stopped"))
                line.close()
            finally:
                app.destroy()
        files = session.list_captures(d)
        self.assertEqual(len(files), 1, files)
        self.assertEqual([p.data for p in read_packets(os.path.join(d, files[0]))], [REP])


class SizeLimitTests(unittest.TestCase):
    def test_warns_then_stops(self):
        lim = session.SizeLimit(10, stop=True)
        gb = session.SizeLimit.GB
        self.assertEqual(lim.check(7 * gb), ("", False))
        msg, stop = lim.check(8 * gb)
        self.assertIn("close to the 10 GB limit", msg)
        self.assertFalse(stop)
        self.assertEqual(lim.check(9 * gb), ("", False))      # warned once
        self.assertTrue(lim.check(10 * gb)[1])

    def test_warn_only_and_off(self):
        gb = session.SizeLimit.GB
        lim = session.SizeLimit(10, stop=False)
        seen = [bool(lim.check(n * gb)[0]) for n in (8, 10, 11, 20, 21)]
        self.assertEqual(seen, [True, True, False, True, False])
        self.assertFalse(lim.check(500 * gb)[1])
        off = session.SizeLimit(0, stop=True)
        self.assertFalse(off.due())
        self.assertEqual(off.check(500 * gb), ("", False))

    def capture_cli(self, *extra):
        from bustap import cli
        out = tempfile.mkdtemp()
        port, conn = line_server()

        def feed():
            line = conn()
            try:
                for _ in range(60):
                    line.sendall(REP * 20)
                    time.sleep(0.05)
            except OSError:
                pass
            line.close()
        threading.Thread(target=feed, daemon=True).start()
        with mock.patch.object(session.SizeLimit, "EVERY", 0.2), self.assertRaises(SystemExit):
            cli.main(["capture", "--out", out, "--com", f"socket://127.0.0.1:{port}@115200",
                      "--quiet", "--duration", "3", *extra])
        d = os.path.join(out, os.listdir(out)[0])
        with open(os.path.join(d, "session.json")) as fh:
            return d, json.load(fh)

    def test_cli_stops_at_the_limit_and_keeps_the_data(self):
        d, meta = self.capture_cli("--max-gb", "0.000002")      # 2 kB
        self.assertEqual(meta["stopped_by"], "size limit")
        self.assertLess(meta["stopped"] - meta["started"], 2.9)
        self.assertGreater(len(list(read_packets(os.path.join(d, meta["files"][0])))), 0)

    def test_cli_only_warns_by_default(self):
        with mock.patch.object(session.SizeLimit, "DEFAULT_GB", 0.000002):
            _, meta = self.capture_cli()
        self.assertNotIn("stopped_by", meta)

    def test_no_disk_for_merge_keeps_parts(self):
        s = session.Session(tempfile.mkdtemp(), "full", log=lambda m: logs.append(m), one_file=True)
        logs = []
        s.start()
        tcp_capture(os.path.join(s.dir, "eth_a.pcapng"))
        self.assertGreater(s.size_bytes(), 0)
        with mock.patch.object(session.shutil, "disk_usage", return_value=types.SimpleNamespace(free=10)):
            s.stop()
        self.assertEqual(s.meta["files"], ["eth_a.pcapng"])
        self.assertIn("not enough free disk", logs[0])

    def test_gui_stops_at_the_limit(self):
        try:
            import tkinter
            tkinter.Tk().destroy()
        except Exception:
            self.skipTest("tkinter/display not available")
        from bustap.gui import App
        port, conn = line_server()
        with mock.patch.object(session.SizeLimit, "EVERY", 0.2):
            app = App()
            try:
                app.sessions_root.set(tempfile.mkdtemp())
                self.assertEqual((app.cap_max_gb.get(), app.cap_max_stop.get()), ("10", True))
                app.cap_max_gb.set("0.000002")
                app.cap_echo.set(False)
                app.ser_tv.insert("", "end", values=("listen", f"socket://127.0.0.1:{port}", "", "115200"))
                app._start_capture()
                s = app.capture_session
                line = conn()
                line.sendall(REP * 500)
                end = time.time() + 15
                while (app.capture_session or app.cap_stopping) and time.time() < end:
                    app.update()
                    time.sleep(0.02)
                line.close()
                self.assertFalse(app.capture_session or app.cap_stopping)
                self.assertEqual(str(app.cap_start["state"]), "normal")
            finally:
                app.destroy()
        self.assertEqual(s.meta["stopped_by"], "size limit")
        self.assertEqual(s.meta["files"], ["capture_all.pcapng"])


class DirectCaptureTests(unittest.TestCase):
    """--com: the PC's own COM ports read directly (socket:// stands in for COM ports)."""

    def test_comspec(self):
        c = session.ComSpec("COM3@115200")
        self.assertEqual((c.tx, c.rx, c.baud, c.name), (None, "COM3", 115200, "COM3"))
        c = session.ComSpec("COM3+COM4")
        self.assertEqual((c.tx, c.rx, c.baud, c.name), ("COM3", "COM4", 9600, "COM3+COM4"))
        c = session.ComSpec("socket://127.0.0.1:5000+socket://127.0.0.1:5001@19200")
        self.assertEqual((c.tx, c.rx), ("socket://127.0.0.1:5000", "socket://127.0.0.1:5001"))
        with self.assertRaises(SystemExit):
            session.ComSpec("COM3@fast")

    def test_listen_one_port(self):
        port, conn = line_server()
        s = session.Session(tempfile.mkdtemp(), "listen")
        s.start()
        s.add_serial_direct(session.ComSpec(f"socket://127.0.0.1:{port}@115200"), GAP_MS, 0, 0, False)
        line = conn()
        for _ in range(3):
            line.sendall(REP)
            time.sleep(0.1)
        s.stop()
        line.close()
        files = session.list_captures(s.dir)
        pk = list(read_packets(os.path.join(s.dir, files[0])))
        self.assertEqual([(p.dir_label, p.data) for p in pk], [("RX", REP)] * 3)
        src = json.load(open(os.path.join(s.dir, "session.json")))["sources"][0]
        self.assertEqual((src["kind"], src["backend"]), ("serial", "listen"))

    def test_y_cable_tap_two_ports_in_time_order(self):
        tx_port, tx_conn = line_server()
        rx_port, rx_conn = line_server()
        s = session.Session(tempfile.mkdtemp(), "tap")
        s.start()
        spec = session.ComSpec(f"socket://127.0.0.1:{tx_port}+socket://127.0.0.1:{rx_port}@115200")
        s.add_serial_direct(spec, GAP_MS, 0, 0, False)
        tx, rx = tx_conn(), rx_conn()
        for _ in range(3):
            tx.sendall(REQ)          # what the app sent, heard on the TX-line port
            time.sleep(0.05)
            rx.sendall(REP)          # the device's answer, heard on the RX-line port
            time.sleep(0.1)
        s.stop()
        tx.close(); rx.close()
        pk = list(read_packets(os.path.join(s.dir, session.list_captures(s.dir)[0])))
        self.assertEqual([p.dir_label for p in pk], ["TX", "RX"] * 3)
        self.assertEqual([p.data for p in pk], [REQ, REP] * 3)
        # learn works on a tap capture like on a bridge capture
        rules = simulate.learn(os.path.join(s.dir, session.list_captures(s.dir)[0]))
        self.assertEqual(len(rules["rules"]), 1)


class OneFileTests(unittest.TestCase):
    """--one-file: every source ends up in capture_all.pcapng, in time order."""

    def test_merge_files_stdlib(self):
        tmp = tempfile.mkdtemp()
        a, b, out = (os.path.join(tmp, n) for n in ("a.pcapng", "b.pcapng", "o.pcapng"))
        serial_capture(a)                      # t0 .. t0+0.41
        tcp_capture(b)                         # t0 .. t0+0.11
        self.assertEqual(merge_files([a, b], out), 15)
        pk = list(read_packets(out))
        self.assertEqual([p.ts for p in pk], sorted(p.ts for p in pk))
        self.assertEqual({(p.linktype, p.if_name) for p in pk},
                         {(LINKTYPE_USER0, "COM1"), (LINKTYPE_ETHERNET, "eth0")})
        self.assertEqual([p.dir_label for p in pk if p.linktype == LINKTYPE_USER0], ["TX", "RX"] * 5)

    def test_session_one_file_with_com_and_eth(self):
        port, conn = line_server()
        s = session.Session(tempfile.mkdtemp(), "one", one_file=True)
        s.start()
        s.add_serial_direct(session.ComSpec(f"socket://127.0.0.1:{port}@115200"), GAP_MS, 0, 0, False)
        tcp_capture(os.path.join(s.dir, "eth_Ethernet_2.pcapng"), t0=time.time())  # as dumpcap would
        line = conn()
        line.sendall(REP)
        time.sleep(0.1)
        s.stop()
        line.close()
        self.assertEqual(session.list_captures(s.dir), ["capture_all.pcapng"])
        pk = list(read_packets(os.path.join(s.dir, "capture_all.pcapng")))
        self.assertEqual(len(pk), 6)
        self.assertEqual({p.linktype for p in pk}, {LINKTYPE_USER0, LINKTYPE_ETHERNET})
        meta = json.load(open(os.path.join(s.dir, "session.json")))
        self.assertEqual(sorted(meta["merged_from"]), ["eth_Ethernet_2.pcapng",
                                                       f"serial_socket_127.0.0.1_{port}_00001.pcapng"])


class MultiSimulateTests(unittest.TestCase):
    """simulate every recorded serial device of a session at once, one port each."""

    def test_serial_targets(self):
        self.assertEqual(simulate.serial_targets(["COM11,COM12@19200", "com11", "COM13"], 9600),
                         [("COM11", 9600), ("COM12", 19200), ("COM13", 9600)])

    def test_session_fleet_answers_each_port_with_its_own_device(self):
        sdir = tempfile.mkdtemp()
        other_req, other_rep = b"\x02\x01", b"\x02\x81\x07"
        serial_capture(os.path.join(sdir, "serial_COM1.pcapng"))
        with PcapngWriter(os.path.join(sdir, "serial_COM2.pcapng"),
                          [Interface(LINKTYPE_USER0, name="COM2")]) as w:
            w.write(0, 1_700_000_000.0, other_req, DIR_OUTBOUND)
            w.write(0, 1_700_000_000.01, other_rep, DIR_INBOUND)
        json.dump({"name": "s", "started": 1_700_000_000.0, "sources": [
            {"kind": "serial", "dev": "COM1", "baud": 115200},
            {"kind": "serial", "dev": "COM2", "baud": 115200}]},
            open(os.path.join(sdir, "session.json"), "w"))
        devs = simulate.learn_session(sdir)
        self.assertEqual(sorted(devs), ["COM1", "COM2"])
        self.assertEqual(devs["COM2"]["baud"], 115200)

        apps = {name: line_server() for name in devs}      # the application side of each port
        self.log = []
        fleet = simulate.Fleet(log=self.log.append)
        rec = os.path.join(sdir, "sim.pcapng")
        for name, d in devs.items():
            target = f"socket://127.0.0.1:{apps[name][0]}"
            fleet.add(simulate.Device(d), "serial", target, d["baud"], GAP_MS,
                      simulate.record_path(rec, target, True))
        fleet.start()
        got = {}
        for name, req, n in (("COM1", REQ, len(REP)), ("COM2", other_req, len(other_rep))):
            c = apps[name][1]()
            c.settimeout(2)
            c.sendall(req)
            buf = b""
            try:
                while len(buf) < n:
                    buf += c.recv(100)
            except socket.timeout:
                self.fail(f"{name}: no reply; simulator log: {self.log}")
            got[name] = buf
            c.close()
        fleet.stop()
        self.assertEqual(got, {"COM1": REP, "COM2": other_rep})
        self.assertEqual(fleet.stats["replied"], 2)
        self.assertEqual(len([f for f in os.listdir(sdir) if f.startswith("sim_")]), 2)


@unittest.skipUnless(sys.platform.startswith("win"), "the setup scripts are Windows PowerShell")
class SetupScriptTests(unittest.TestCase):
    """tools\\setup\\install.ps1 / uninstall.ps1 on a tiny fake package: install, upgrade keeps
    sessions, uninstall removes program + shortcuts. Temp Start menu, no registry."""
    SETUP = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "setup")
    PS = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0",
                      "powershell.exe")

    def ps(self, script, *args):
        r = subprocess.run([self.PS, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script, *args],
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r.stdout

    def fake_zip(self, d, version):
        import zipfile
        z = os.path.join(d, f"pkg{version}.zip")
        with zipfile.ZipFile(z, "w") as zf:
            zf.writestr("BusTap-portable/bustap/__init__.py", f'__version__ = "{version}"\n')
            zf.writestr("BusTap-portable/python/python.exe", "")
            zf.writestr("BusTap-portable/python/pythonw.exe", "")
        return z

    def test_install_upgrade_uninstall(self):
        with tempfile.TemporaryDirectory() as d:
            target, menu = os.path.join(d, "BusTap"), os.path.join(d, "menu")
            install = os.path.join(self.SETUP, "install.ps1")
            data = os.path.join(d, "Documents", "BusTap")
            common = ["-Target", target, "-StartMenu", menu, "-Data", data, "-Quiet", "-NoRegister"]
            self.assertIn("installed", self.ps(install, *common, "-Zip", self.fake_zip(d, "1.0")))
            for f in ("bustap.bat", "uninstall.ps1", "install.json"):
                self.assertTrue(os.path.isfile(os.path.join(target, f)), f)
            self.assertEqual(sorted(os.listdir(menu)), ["BusTap (administrator).lnk", "BusTap command prompt.lnk",
                                                        "BusTap.lnk", "Uninstall BusTap.lnk"])
            with open(os.path.join(menu, "BusTap (administrator).lnk"), "rb") as fh:
                self.assertTrue(fh.read()[0x15] & 0x20, "run-as-admin flag")
            os.makedirs(os.path.join(target, "sessions", "s1"))
            self.assertIn("updated", self.ps(install, *common, "-Zip", self.fake_zip(d, "2.0")))
            self.assertTrue(os.path.isdir(os.path.join(target, "sessions", "s1")), "upgrade kept sessions")
            with open(os.path.join(target, "install.json")) as fh:
                self.assertEqual(json.load(fh)["version"], "2.0")
            # a non-BusTap folder is never wiped: setup installs into a BusTap subfolder instead
            other = os.path.join(d, "other")
            os.makedirs(other)
            open(os.path.join(other, "keep.txt"), "w").close()
            self.ps(install, "-Target", other, "-StartMenu", os.path.join(d, "menu2"), "-Data", data,
                    "-Quiet", "-NoRegister", "-Zip", self.fake_zip(d, "3.0"))
            self.assertTrue(os.path.isfile(os.path.join(other, "keep.txt")))
            self.assertTrue(os.path.isfile(os.path.join(other, "BusTap", "bustap", "__init__.py")))
            # uninstall removes program + shortcuts and moves leftover sessions to the data folder
            self.ps(os.path.join(target, "uninstall.ps1"), "-Quiet")
            self.assertFalse(os.path.exists(target))
            self.assertFalse(os.path.exists(menu))
            moved = [n for n in os.listdir(data) if n.startswith("sessions-from-program-folder-")]
            self.assertEqual(len(moved), 1)
            self.assertTrue(os.path.isdir(os.path.join(data, moved[0], "s1")))


def _event_xml(log, record, when, level, provider, eid, message, data=None):
    d = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in (data or {}).items())
    return (f"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            f"<Provider Name='{provider}'/><EventID Qualifiers='0'>{eid}</EventID><Level>{level}</Level>"
            f"<TimeCreated SystemTime='{when}'/><EventRecordID>{record}</EventRecordID>"
            f"<Channel>{log}</Channel><Computer>PC1</Computer></System><EventData>{d}</EventData>"
            f"<RenderingInfo Culture='en-US'><Message>{message}</Message></RenderingInfo></Event>")


class EventTests(unittest.TestCase):
    """Windows events: parse wevtutil XML, poll only new records, record them in a session."""

    def test_parse_logs_and_events(self):
        from bustap import winevent
        self.assertEqual(winevent.parse_logs(["default,pnp", "system"]),
                         ["System", "Application", "Microsoft-Windows-Kernel-PnP/Configuration"])
        xml = "<Events>" + _event_xml("System", 7, "2026-12-21T10:19:34.6679625Z", 2, "Service Control Manager",
                                      7000, "The X service failed&#13;&#10; to start.", {"param1": "X"}) + "</Events>"
        [e] = winevent.parse_events(xml)
        self.assertEqual((e["log"], e["record"], e["level_name"], e["event_id"]),
                         ("System", 7, "ERROR", 7000))
        self.assertEqual(e["message"], "The X service failed to start.")
        self.assertAlmostEqual(e["ts"], dt.datetime(2026, 12, 21, 10, 19, 34, 667962,
                                                    tzinfo=dt.timezone.utc).timestamp(), places=5)
        self.assertEqual(e["data"], {"param1": "X"})
        self.assertEqual(winevent.parse_events(""), [])

    def test_session_records_new_events_only(self):
        from bustap import winevent
        from bustap.simulate import learn_session
        now = time.time()
        iso = lambda t: dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        new = {"System": [_event_xml("System", 101, iso(now + 0.2), 2, "Disk", 51, "disk error")],
               "Application": [_event_xml("Application", 51, iso(now + 0.1), 4, "MyApp", 1, "started")]}
        served = set()

        def fake(args):
            if args[0] == "gl":
                return "enabled: true\n"
            log = args[1]
            if "/rd:true" in args:      # newest record when the capture starts: 100 / 50
                return "<Events>" + _event_xml(log, 100 if log == "System" else 50, iso(now - 60), 4,
                                               "Old", 1, "old") + "</Events>"
            if log in served:
                return "<Events></Events>"
            served.add(log)
            return "<Events>" + "".join(new[log]) + "</Events>"

        with tempfile.TemporaryDirectory() as d, mock.patch.object(winevent, "wevtutil", side_effect=fake):
            s = session.Session(d, "ev", log=lambda m: None, one_file=True)
            s.start()
            s.add_events(["System", "Application"], 0, 0, echo=False, interval=0.05)
            time.sleep(0.4)
            s.stop()
            self.assertEqual(s.meta["files"], ["capture_all.pcapng"])
            path = os.path.join(s.dir, "capture_all.pcapng")
            pkts = list(read_packets(path))
            self.assertEqual([p.data.decode().split(": ", 1)[1] for p in pkts], ["started", "disk error"])
            self.assertEqual({p.linktype for p in pkts}, {148})
            self.assertEqual(pkts[1].comment, "ERROR Disk 51")
            self.assertEqual(sorted(i.name for i in read_interfaces(path)),
                             ["winevent:Application", "winevent:System"])
            with open(os.path.join(s.dir, "events.jsonl"), encoding="utf-8") as fh:
                self.assertEqual([json.loads(x)["record"] for x in fh], [51, 101])
            self.assertEqual(learn_session(s.dir), {})          # events are never serial traffic

    def test_missing_and_denied_logs_are_skipped(self):
        from bustap import winevent

        def fake(args):
            if args[1] == "Nope":
                raise winevent.EventLogError(15007, "channel not found")
            if args[0] == "qe":
                raise winevent.EventLogError(5, "Access is denied.")
            return "enabled: true\n"
        msgs = []
        with mock.patch.object(winevent, "wevtutil", side_effect=fake):
            w = winevent.EventWatcher(["Nope", "Security"], lambda e: None, msgs.append).open()
        self.assertEqual(w.active, [])
        self.assertTrue(any("does not exist" in m for m in msgs))
        self.assertTrue(any("administrator" in m for m in msgs))

    @unittest.skipUnless(sys.platform.startswith("win"), "wevtutil is Windows")
    def test_real_system_log_readable(self):
        from bustap import winevent
        self.assertEqual(winevent.log_state("System"), "enabled")
        self.assertGreater(winevent.latest_record("System"), 0)


class ComListTests(unittest.TestCase):
    """COM ports beyond pyserial's Ports class (com0com, multiport cards) and the blocked-driver hint."""
    PNPUTIL = """Microsoft PnP Utility

Instance ID:                ROOT\\COM0COM\\0001
Device Description:         com0com - bus for serial port pair emulator 1 (COM# <-> COM#)
Class Name:                 CNCPorts
Status:                     Problem
Problem Code:               52 (0x34) [CM_PROB_UNSIGNED_DRIVER]

Instance ID:                ROOT\\COM0COM\\0002
Device Description:         com0com - bus for serial port pair emulator 2
Status:                     Started
"""

    def test_registry_ports_merged_and_sorted(self):
        class P:
            def __init__(self, dev):
                self.device, self.description, self.hwid = dev, f"USB Serial ({dev})", "USB\\VID"
        fake = types.SimpleNamespace(comports=lambda: [P("COM10"), P("COM3")])
        reg = {"COM3": "\\Device\\Serial0", "COM5": "\\Device\\com0com10", "CNCB0": "\\Device\\com0com20",
               "COM12": "\\Device\\MxSer0"}
        with mock.patch.dict(sys.modules, {"serial.tools.list_ports": fake}), \
             mock.patch("serial.tools.list_ports", fake, create=True), \
             mock.patch.object(tools, "serialcomm", return_value=reg):
            ports = tools.list_com_ports()
        self.assertEqual([p["device"] for p in ports], ["COM3", "COM5", "COM10", "COM12", "\\\\.\\CNCB0"])
        self.assertEqual(ports[0]["description"], "USB Serial (COM3)")       # pyserial's text wins
        self.assertIn("com0com virtual port", ports[1]["description"])

    def test_pnputil_parse_and_unsigned_driver_hint(self):
        devs = tools.parse_pnputil(self.PNPUTIL)
        self.assertEqual(len(devs), 2)
        self.assertTrue(devs[0]["Problem Code"].startswith("52"))
        with mock.patch.object(tools, "run", return_value=subprocess.CompletedProcess([], 0, self.PNPUTIL, "")), \
             mock.patch.object(tools, "IS_WIN", True), mock.patch("os.path.isfile", return_value=True):
            self.assertIn("signature not accepted", tools.com0com_problem())
        with mock.patch.object(tools, "device_problems", return_value=[]):
            self.assertEqual(tools.com0com_problem(), "")


class CaptureProblemTests(unittest.TestCase):
    """The empty-interface message must name the real cause, not always 'install Wireshark'."""

    def diagnose(self, rc=0, out="", err="", npcap="running", dumpcap="dumpcap.exe"):
        with mock.patch.object(tools, "find", return_value=dumpcap), \
             mock.patch.object(tools, "run", return_value=subprocess.CompletedProcess([], rc, out, err)), \
             mock.patch.object(tools, "service_state", return_value=npcap):
            return tools.capture_problem()

    def test_ok_when_ethernet_listed(self):
        self.assertEqual(self.diagnose(out="1. \\Device\\NPF_{A} (Ethernet)\n"), "")

    def test_no_dumpcap(self):
        self.assertIn("dumpcap not found", self.diagnose(dumpcap=None))

    def test_missing_vc_runtime(self):
        self.assertIn("Visual C++", self.diagnose(rc=0xC0000135))

    def test_npcap_not_installed(self):
        self.assertIn("Npcap is not installed", self.diagnose(rc=1, npcap="not installed"))

    def test_npcap_stopped(self):
        self.assertIn("Npcap service is stopped", self.diagnose(rc=2, npcap="stopped"))


class PrereqTests(unittest.TestCase):
    def test_installers_found_by_kind_newest_wins(self):
        with tempfile.TemporaryDirectory() as d:
            for f in ("npcap-1.79.exe", "npcap-1.90.exe", "USBPcapSetup-1.5.4.0.exe",
                      "Setup_com0com_v3.0.0.0_W7_x64_signed.exe", "pyserial-3.5-py2.py3-none-any.whl",
                      "readme.txt"):
                open(os.path.join(d, f), "w").close()
            found = tools.prereq_installers([d])
            self.assertEqual(set(found), {"npcap", "usbpcap", "com0com", "pyserial"})
            self.assertTrue(found["npcap"].endswith("npcap-1.90.exe"))
            self.assertTrue(tools.prereq_present("pyserial"))


class InterfaceTests(unittest.TestCase):
    DUMP = """1. \\Device\\NPF_{AAA} (Ethernet 2)
2. \\Device\\NPF_{BBB} (Wi-Fi)
3. \\Device\\NPF_Loopback (Adapter for loopback traffic capture)
4. \\\\.\\USBPcap1 (USBPcap1)
5. etwdump (Event Tracing for Windows (ETW) reader)
"""

    def test_all_expands_by_kind_and_names_files(self):
        av = tools.parse_interfaces(self.DUMP)
        self.assertEqual([k for _n, _l, k in av], ["eth", "eth", "eth", "usb", "other"])
        eth = tools.resolve_ifaces(["all"], "eth", av)
        self.assertEqual([f for _n, f in eth], ["Ethernet 2", "Wi-Fi"])
        self.assertEqual(tools.resolve_ifaces(["all"], "usb", av), [("\\\\.\\USBPcap1", "USBPcap1")])
        self.assertEqual(tools.resolve_ifaces(["5"], "eth", av), [("5", "5")])
        with self.assertRaises(SystemExit):
            tools.resolve_ifaces(["all"], "usb", av[:2])

    def test_usb_hubs_from_usbpcapcmd_when_wireshark_has_no_extcap(self):
        out = "extcap {version=1.5.4.0}\ninterface {value=\\\\.\\USBPcap1}{display=USBPcap1}\n"
        with mock.patch.object(tools, "find", return_value="USBPcapCMD.exe"), \
             mock.patch.object(tools, "run", return_value=subprocess.CompletedProcess([], 0, out, "")):
            self.assertEqual(tools.usbpcap_interfaces(),
                             [("\\\\.\\USBPcap1", "USBPcap1   [\\\\.\\USBPcap1]", "usb")])


@unittest.skipUnless(sys.platform.startswith("win") and os.environ.get("BUSTAP_TEST_PORTABLE"),
                     "set BUSTAP_TEST_PORTABLE=1 on Windows (copies ~80 MB of Python)")
class PortableBuildTest(unittest.TestCase):
    def test_package_runs_without_installed_python(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        out = tempfile.mkdtemp()
        subprocess.run([sys.executable, os.path.join(root, "tools", "build_portable.py"), "--out", out,
                        "--no-wireshark", "--no-zip"], check=True, capture_output=True)
        pkg = os.path.join(out, "BusTap-portable")
        env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
        r = subprocess.run([os.path.join(pkg, "python", "python.exe"), "-s", "-c",
                            "import bustap, serial, tkinter; print(bustap.__file__)"],
                           cwd=tempfile.gettempdir(), env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(r.stdout.strip().startswith(pkg))
        for f in ("run.bat", "gui.bat", "install_prereqs.bat", "PORTABLE.txt"):
            self.assertTrue(os.path.isfile(os.path.join(pkg, f)), f)


class GuiSmokeTest(unittest.TestCase):
    """Builds every tab and runs learn -> simulate -> replay through the GUI.
    Skipped when tkinter or a display is missing (run under xvfb-run on Linux)."""

    def test_gui_simulate_replay(self):
        try:
            import tkinter
            tkinter.Tk().destroy()
        except Exception:
            self.skipTest("tkinter/display not available")
        from bustap.gui import App
        tmp = tempfile.mkdtemp()
        f = os.path.join(tmp, "eth.pcapng")
        tcp_capture(f)
        app = App()
        port = free_port()
        app.sm_src.set("learn"); app.sm_learn.set(f); app.sm_lport.set("502")
        app.sm_tr.set("listen"); app.sm_listen.set(f"127.0.0.1:{port}")
        app._start_sim()
        end = time.time() + 0.8
        while time.time() < end:
            app.update(); time.sleep(0.02)
        app.rp_file.set(f); app.rp_mode.set("tcp"); app.rp_sport.set("502")
        app.rp_to.set(f"127.0.0.1:{port}"); app.rp_timeout.set("0.3")
        app._replay()
        end = time.time() + 3
        while time.time() < end and "match" not in app.rp_result.get():
            app.update(); time.sleep(0.02)
        app._stop_sim()
        result = app.rp_result.get()
        app.destroy()
        self.assertIn("2 match", result)


if __name__ == "__main__":
    unittest.main()
