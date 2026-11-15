"""End-to-end tests that need no hardware: pyserial socket:// ports and local TCP stand in
for COM ports and devices. Run: python -m unittest discover -s tests -v"""
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from bustap import export, netparse, replay, session, simulate  # noqa: E402
from bustap.pcapng import (DIR_INBOUND, DIR_OUTBOUND, LINKTYPE_ETHERNET, LINKTYPE_USER0,  # noqa: E402
                           Interface, PcapngWriter, copy_window, read_interfaces,
                           read_packets, split_by_time)
from bustap.serialio import Framer, TimeOrder  # noqa: E402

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
        s.add_serial_bridge(spec, 5, 0, 0, echo=False)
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
            time.sleep(0.05)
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
