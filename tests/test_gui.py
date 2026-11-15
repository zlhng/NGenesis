"""GUI tests: form specs and the child-process runner; the window only where a display exists."""
import os
import queue
import socket
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from bustap import cli, gui, session  # noqa: E402
from test_bustap import REQ, free_port, serial_capture  # noqa: E402

SAMPLE = {"text": "x1", "file": "c.pcapng", "dir": "sess", "save": "out.json"}


def filled(page):
    """Defaults plus a dummy value for every required field."""
    v = gui.defaults(page)
    for f in page.fields:
        if f.required and not v[f.dest]:
            v[f.dest] = "5" if f.dest in ("every_sec", "server_port") else SAMPLE[f.kind]
    return v


def drain(test, runner, timeout=20):
    lines, end = [], time.time() + timeout
    while time.time() < end:
        try:
            kind, payload = runner.events.get(timeout=0.2)
        except queue.Empty:
            continue
        if kind == "exit":
            return lines, payload
        lines.append(payload)
    runner.proc.kill()
    test.fail(f"child did not exit; output so far: {lines}")


class FormTests(unittest.TestCase):
    def test_every_page_builds_a_command_the_cli_accepts(self):
        parser = cli.build_parser()
        for page in gui.PAGES:
            argv = gui.build_argv(page, filled(page))
            a = parser.parse_args(argv)                      # SystemExit = GUI and CLI drifted
            self.assertEqual(argv[:len(page.prefix)], list(page.prefix))
            for f in page.fields:
                self.assertTrue(hasattr(a, f.dest), f"{page.key}: CLI has no '{f.dest}'")

    def test_build_argv_values(self):
        page = gui.PAGE_BY_KEY["capture"]
        v = gui.defaults(page)
        v.update(name="buy off", eth="Ethernet 2 ; 3", serial="CNCB0:COM1@115200", quiet=True,
                 rotate_sec="300")
        argv = gui.build_argv(page, v)
        a = cli.build_parser().parse_args(argv)
        self.assertEqual((a.name, a.eth, a.serial, a.quiet, a.rotate_sec, a.rotate_mb),
                         ("buy off", ["Ethernet 2", "3"], ["CNCB0:COM1@115200"], True, 300, 0))
        self.assertNotIn("--rotate-mb", argv)                # defaults stay off the command line
        self.assertIn('"buy off"', gui.command_line(argv))
        with self.assertRaises(ValueError):
            gui.build_argv(gui.PAGE_BY_KEY["mark"], {"session": "s", "label": " "})
        sl = gui.build_argv(gui.PAGE_BY_KEY["slice"], {"session": "s", "frm": "a", "to": "+5"})
        self.assertEqual(sl, ["slice", "--from", "a", "--to", "+5", "s"])

    def test_machine_changing_commands_need_confirmation(self):
        yes = [["service", "start"], ["connect", "com0com", "--pair", "COM10,COM11"],
               ["connect", "com0com", "--remove", "0"],
               ["connect", "vm", "--vm", "x", "--mode", "off"],
               ["connect", "ip", "--nic", "n", "--ip", "1.2.3.4/24"]]
        no = [["service", "status"], ["connect", "com0com"], ["doctor"], ["capture", "--eth", "1"],
              ["simulate", "--listen", "127.0.0.1:1"]]
        self.assertTrue(all(gui.changes_machine(a) for a in yes))
        self.assertFalse(any(gui.changes_machine(a) for a in no))


class RunnerTests(unittest.TestCase):
    def test_streams_output_and_exit_code(self):
        tmp = tempfile.mkdtemp()
        serial_capture(os.path.join(tmp, "serial_COM1.pcapng"))
        r = gui.Runner(["export", tmp, "--format", "csv"])
        r.start()
        lines, code = drain(self, r)
        self.assertEqual(code, 0, lines)
        self.assertTrue(any(x.endswith(".csv") and os.path.exists(x) for x in lines), lines)

    def test_stop_ends_simulator_cleanly(self):
        port = free_port()
        rec = os.path.join(tempfile.mkdtemp(), "rec.pcapng")
        r = gui.Runner(["simulate", "--listen", f"127.0.0.1:{port}", "--record", rec])
        r.start()
        conn = None
        for _ in range(80):                                  # wait until it listens
            try:
                conn = socket.create_connection(("127.0.0.1", port), timeout=0.2)
                break
            except OSError:
                time.sleep(0.1)
        self.assertIsNotNone(conn, "simulator never listened")
        conn.close()
        r.stop(grace=8)
        lines, code = drain(self, r)
        self.assertEqual(code, 0, lines)
        self.assertTrue(any("stats:" in x for x in lines), lines)
        self.assertTrue(os.path.exists(rec))

    def test_capture_markers_and_stop(self):
        app_port, dev_port = free_port(), free_port()
        srvs = []
        for p in (app_port, dev_port):
            s = socket.socket()
            s.bind(("127.0.0.1", p))
            s.listen(1)
            s.settimeout(15)
            srvs.append(s)
        tmp = tempfile.mkdtemp()
        r = gui.Runner(["capture", "--out", tmp, "--name", "gui", "--quiet", "--serial",
                        f"socket://127.0.0.1:{app_port}:socket://127.0.0.1:{dev_port}@115200"])
        r.start()
        try:
            app, _ = srvs[0].accept()
            dev, _ = srvs[1].accept()
        except OSError:
            r.proc.kill()
            self.fail(f"capture never connected: {drain(self, r)}")
        app.sendall(REQ)
        dev.settimeout(5)
        got = b""
        while len(got) < len(REQ):                           # the bridge forwards byte-wise
            got += dev.recv(100)
        self.assertEqual(got, REQ)
        self.assertTrue(r.send("homing done"))
        time.sleep(0.5)
        r.stop(grace=8)
        lines, code = drain(self, r)
        for s in (app, dev, *srvs):
            s.close()
        self.assertEqual(code, 0, lines)
        self.assertIn("marker 'homing done'", lines)
        sdir = os.path.join(tmp, os.listdir(tmp)[0])
        self.assertEqual([m["label"] for m in session.read_markers(sdir)], ["homing done"])
        self.assertEqual(len(session.list_captures(sdir)), 1)
        self.assertIsNotNone(session.load_meta(sdir)["stopped"])


class WindowTests(unittest.TestCase):
    def test_window_runs_a_command(self):
        try:
            app = gui.App()
        except Exception as e:
            self.skipTest(f"no display: {e}")
        try:
            for page in gui.PAGES:
                app.select(page.key)
                app.update()
            tmp = tempfile.mkdtemp()
            serial_capture(os.path.join(tmp, "serial_COM1.pcapng"))
            app.select("export")
            app.vars["export"]["path"].set(tmp)
            app.vars["export"]["format"].set("hex")
            self.assertEqual(app.preview.get(), gui.command_line(["export", "--format", "hex", tmp]))
            app.run()
            end = time.time() + 20
            while "[exit" not in app.log_text() and time.time() < end:
                app.update()
                time.sleep(0.02)
            self.assertIn("[exit 0]", app.log_text())
            self.assertEqual(str(app.run_btn["state"]), "normal")
        finally:
            app.destroy()


if __name__ == "__main__":
    unittest.main()
