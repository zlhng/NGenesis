"""BusTap desktop GUI (tkinter, stdlib only). Start with: bustap gui  (or gui.bat)."""
from __future__ import annotations

import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText
from typing import Callable, List, Optional

from . import __version__, tools

PAD = {"padx": 6, "pady": 4}
SERIAL_MODES = {
    "listen": "A = the PC's own COM port to record (nothing else may open it); B unused",
    "tap": "A = port wired to the TX line (app->device), B = port wired to the RX line (Y-cable)",
    "bridge": "A = com0com end the app does NOT open, B = device port (BusTap forwards both ways)",
}


def open_path(path: str) -> None:
    if tools.IS_WIN:
        os.startfile(path)  # type: ignore[attr-defined]
    else:
        subprocess.Popen(["xdg-open", path])


class LogBox(ScrolledText):
    MAX_LINES = 5000

    def __init__(self, master, **kw):
        super().__init__(master, height=10, wrap="none", font=("Consolas", 9), **kw)
        self.configure(state="disabled")

    def append(self, text: str) -> None:
        self.configure(state="normal")
        self.insert("end", text.rstrip("\n") + "\n")
        lines = int(self.index("end-1c").split(".")[0])
        if lines > self.MAX_LINES:
            self.delete("1.0", f"{lines - self.MAX_LINES}.0")
        self.see("end")
        self.configure(state="disabled")

    def clear(self) -> None:
        self.configure(state="normal")
        self.delete("1.0", "end")
        self.configure(state="disabled")


def labeled(parent, text: str, var: tk.Variable, width: int = 12, row: int = 0, col: int = 0,
            values: Optional[List[str]] = None) -> ttk.Widget:
    ttk.Label(parent, text=text).grid(row=row, column=col, sticky="w", **PAD)
    w = ttk.Combobox(parent, textvariable=var, width=width, values=values or []) if values is not None \
        else ttk.Entry(parent, textvariable=var, width=width)
    w.grid(row=row, column=col + 1, sticky="we", **PAD)
    return w


def browse_row(parent, text: str, var: tk.StringVar, row: int, mode: str = "open",
               filetypes=(("Captures", "*.pcapng *.pcap"), ("All files", "*.*")), width: int = 50):
    ttk.Label(parent, text=text).grid(row=row, column=0, sticky="w", **PAD)
    ttk.Entry(parent, textvariable=var, width=width).grid(row=row, column=1, columnspan=3, sticky="we", **PAD)

    def pick():
        if mode == "dir":
            p = filedialog.askdirectory(initialdir=var.get() or ".")
        elif mode == "save":
            p = filedialog.asksaveasfilename(filetypes=filetypes)
        else:
            p = filedialog.askopenfilename(filetypes=filetypes)
        if p:
            var.set(p)
    ttk.Button(parent, text="Browse…", command=pick).grid(row=row, column=4, **PAD)


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(f"BusTap {__version__} — capture · replay · simulate")
        self.geometry("1040x720")
        self.minsize(900, 600)
        self.q: "queue.Queue[tuple]" = queue.Queue()
        self.status = tk.StringVar(value="ready")
        self.sessions_root = tk.StringVar(value=os.path.abspath("sessions"))
        self._ifaces: List[tuple] = []
        self.capture_session = None
        self.cap_stopping = False
        self.sim = None
        self.sim_thread: Optional[threading.Thread] = None

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True)
        self.nb = nb
        for name, builder in (("Setup", self._tab_setup), ("Capture", self._tab_capture),
                              ("Sessions", self._tab_sessions), ("Replay", self._tab_replay),
                              ("Simulate", self._tab_simulate), ("Connect", self._tab_connect)):
            f = ttk.Frame(nb)
            nb.add(f, text=name)
            builder(f)
        ttk.Label(self, textvariable=self.status, anchor="w", relief="sunken").pack(fill="x")
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(100, self._drain)
        self.after(200, self.refresh_setup)

    # ------------------------------------------------------------ plumbing
    def logger(self, box: LogBox) -> Callable[[str], None]:
        return lambda text: self.q.put((box, str(text)))

    def ui(self, fn: Callable[[], None]) -> None:
        """Schedule fn on the Tk thread (safe to call from worker threads)."""
        self.q.put((None, fn))

    def _drain(self) -> None:
        try:
            for _ in range(500):
                box, item = self.q.get_nowait()
                if box is None:
                    item()
                else:
                    box.append(item)
        except queue.Empty:
            pass
        self.after(100, self._drain)

    def bg(self, box: LogBox, fn: Callable, done: Optional[Callable] = None, label: str = "") -> None:
        """Run fn in a thread; its errors go to the log box instead of killing the GUI."""
        log = self.logger(box)
        if label:
            self.status.set(f"{label}…")

        def run():
            result = None
            try:
                result = fn(log)
            except SystemExit as e:
                log(str(e) or "stopped")
            except Exception as e:  # noqa: BLE001
                log(f"error: {type(e).__name__}: {e}")
            finally:
                if label:
                    self.ui(lambda: self.status.set(f"{label}: done"))
                if done:
                    self.ui(lambda: done(result))
        threading.Thread(target=run, daemon=True).start()

    def _on_close(self) -> None:
        if self.cap_stopping:
            messagebox.showinfo("BusTap", "Still saving the capture. Close BusTap when it is done.")
            return
        if self.capture_session and not messagebox.askyesno("BusTap", "A capture is running. Stop it and quit?"):
            return
        if self.capture_session:
            self.capture_session.stop()
        if self.sim:
            self.sim.stop()
        self.destroy()

    def com_ports(self) -> List[str]:
        return [p["device"] for p in tools.list_com_ports()]

    # ------------------------------------------------------------ Setup
    def _tab_setup(self, f: ttk.Frame) -> None:
        cols = ("item", "purpose", "status", "detail")
        tv = ttk.Treeview(f, columns=cols, show="headings", height=13)
        for c, w in zip(cols, (140, 170, 80, 560)):
            tv.heading(c, text=c.capitalize())
            tv.column(c, width=w, anchor="w")
        tv.tag_configure("miss", foreground="#b00020")
        tv.tag_configure("opt", foreground="#777777")
        tv.pack(fill="x", **PAD)
        self.setup_tv = tv
        bar = ttk.Frame(f)
        bar.pack(fill="x")
        ttk.Button(bar, text="Re-check", command=self.refresh_setup).pack(side="left", **PAD)
        ttk.Button(bar, text="Install prerequisites…", command=self._install_prereqs).pack(side="left", **PAD)
        ttk.Button(bar, text="Start Npcap/USBPcap services", command=self._start_services).pack(side="left", **PAD)
        ttk.Button(bar, text="List interfaces, COM ports, VMs", command=self._list_all).pack(side="left", **PAD)
        self.setup_log = LogBox(f)
        self.setup_log.pack(fill="both", expand=True, **PAD)

    def refresh_setup(self) -> None:
        def work(log):
            rows = []
            for name, (purpose, required, _) in tools.TOOLS.items():
                p = tools.find(name)
                rows.append((name, purpose, "OK" if p else ("MISSING" if required else "—"),
                             p or "not found", bool(p) or not required, bool(p)))
            for svc, purpose in tools.SERVICES.items():
                st = tools.service_state(svc)
                rows.append((f"service:{svc}", purpose, "OK" if st == "running" else "—", st,
                             st == "running" or svc != "npcap", st == "running"))
            try:
                import serial
                rows.append(("pyserial", "serial I/O", "OK", serial.__version__, True, True))
            except ImportError:
                rows.append(("pyserial", "serial I/O", "MISSING", "pip install pyserial", False, False))
            c0c = tools.com0com_problem()
            if c0c:
                rows.append(("com0com driver", "virtual COM pairs", "PROBLEM", c0c, True, False))
            problem = tools.capture_problem()
            rows.append(("ethernet", "Ethernet capture", "OK" if not problem else "PROBLEM",
                         problem or "dumpcap lists network interfaces", not problem, not problem))
            adm = tools.is_admin()
            rows.append(("admin", "connect, USB capture", "OK" if adm else "—",
                         "elevated" if adm else "not elevated (some Connect actions need it)", True, adm))
            return rows

        def done(rows):
            if not rows:
                return
            self.setup_tv.delete(*self.setup_tv.get_children())
            for name, purpose, st, detail, fine, present in rows:
                tag = () if present else (("opt",) if fine else ("miss",))
                self.setup_tv.insert("", "end", values=(name, purpose, st, detail), tags=tag)
            missing = [r[0] for r in rows if not r[4]]
            self.status.set("missing required: " + ", ".join(missing) if missing else "all required tools found")
        self.bg(self.setup_log, work, done)

    def _start_services(self) -> None:
        def work(log):
            for svc in tools.SERVICES:
                log(f"{svc}: {tools.service_start(svc)}")
        self.bg(self.setup_log, work, lambda _: self.refresh_setup())

    def _install_prereqs(self) -> None:
        """Find bundled installers, ask which to run, then run them one by one (UAC per driver)."""
        def scan(log):
            found = tools.prereq_installers()
            if not found:
                log("no installers found in prereqs\\ or offline\\")
            return [(k, p, tools.prereq_present(k)) for k, p in found.items()]

        def ask(items):
            if not items:
                return
            todo = [(k, p) for k, p, have in items if not have]
            if not todo:
                names = ", ".join(k for k, _, _ in items)
                if not messagebox.askyesno("BusTap", f"Already installed: {names}.\n\nRun the installers again anyway?"):
                    return
                todo = [(k, p) for k, p, _ in items if k != "wireshark"]
            lines = "\n".join(f"• {k}: {os.path.basename(p)}  ({tools.PREREQS[k][1]})" for k, p in todo)
            if not messagebox.askyesno("BusTap", "Install these on this PC?\n\n" + lines +
                                       "\n\nEach driver installer asks for administrator rights."):
                return

            def work(log):
                for k, p in todo:
                    log(f"installing {k}: {p}")
                    code = tools.install_prereq(k, p)
                    log(f"{k}: {'done' if code == 0 else f'exit code {code} (cancelled or failed)'}")
                if any(k == "usbpcap" for k, _ in todo):
                    log("USBPcap: reboot before capturing USB")
            self.bg(self.setup_log, work, lambda _: self.refresh_setup(), label="Installing prerequisites")
        self.bg(self.setup_log, scan, ask)

    def _list_all(self) -> None:
        def work(log):
            for idx, label, kind in self.load_interfaces():
                log(f"[{kind}] {idx}. {label}")
            c0c = tools.com0com_problem()
            if c0c:
                log(c0c)
            if tools.find("setupc"):
                from .connect import com0com_list
                log(com0com_list())
            if tools.find("VBoxManage"):
                from .connect import vbox_list
                log(vbox_list())
        self.setup_log.clear()
        self.bg(self.setup_log, work)

    def load_interfaces(self) -> List[tuple]:
        """[(capture name, label, 'eth'|'usb'|'com')]: Ethernet/USB from tshark/dumpcap -D, then every
        COM port this PC has (captured in listen mode at the 'COM baud' setting)."""
        found = [i for i in tools.list_capture_interfaces() if i[2] in ("eth", "usb")]
        return found + [(p["device"], f"{p['device']}  {p['description']}", "com")
                        for p in tools.list_com_ports()]

    # ------------------------------------------------------------ Capture
    def _tab_capture(self, f: ttk.Frame) -> None:
        top = ttk.Frame(f)
        top.pack(fill="x")
        self.cap_name = tk.StringVar(value="session")
        labeled(top, "Session name", self.cap_name, 20)
        browse_row(top, "Save under", self.sessions_root, 1, mode="dir")

        mid = ttk.Frame(f)
        mid.pack(fill="both", expand=False)
        lf = ttk.LabelFrame(mid, text="Interfaces: Ethernet, USB, COM (Ctrl+click to pick several)")
        lf.pack(side="left", fill="both", expand=True, **PAD)
        self.iface_list = tk.Listbox(lf, selectmode="extended", height=7, exportselection=False)
        self.iface_list.pack(fill="both", expand=True, **PAD)
        ib = ttk.Frame(lf)
        ib.pack(fill="x")
        ttk.Button(ib, text="Refresh interfaces", command=self._refresh_ifaces).pack(side="left", **PAD)
        ttk.Button(ib, text="All Ethernet", command=lambda: self._select_kind("eth")).pack(side="left", **PAD)
        ttk.Button(ib, text="All USB", command=lambda: self._select_kind("usb")).pack(side="left", **PAD)
        ttk.Button(ib, text="All COM", command=lambda: self._select_kind("com")).pack(side="left", **PAD)
        self.com_baud = tk.StringVar(value="115200")
        ttk.Label(ib, text="COM baud").pack(side="left", padx=(12, 2))
        ttk.Combobox(ib, textvariable=self.com_baud, width=8, values=[
            "9600", "19200", "38400", "57600", "115200", "230400", "460800", "921600"]).pack(side="left", **PAD)

        sf = ttk.LabelFrame(mid, text="Serial taps and bridges (Y-cable, com0com)")
        sf.pack(side="left", fill="both", expand=True, **PAD)
        self.ser_tv = ttk.Treeview(sf, columns=("mode", "a", "b", "baud"), show="headings", height=4)
        for c, t, wd in (("mode", "Mode", 70), ("a", "Port A", 100), ("b", "Port B", 100), ("baud", "Baud", 70)):
            self.ser_tv.heading(c, text=t)
            self.ser_tv.column(c, width=wd)
        self.ser_tv.grid(row=0, column=0, columnspan=8, sticky="nsew", **PAD)
        self.ser_mode = tk.StringVar(value="listen")
        self.ser_app, self.ser_dev, self.ser_baud = tk.StringVar(), tk.StringVar(), tk.StringVar(value="115200")
        mcb = labeled(sf, "Mode", self.ser_mode, 7, row=1, col=0, values=list(SERIAL_MODES))
        mcb.configure(state="readonly")
        mcb.bind("<<ComboboxSelected>>", lambda _e: self._ser_help.set(SERIAL_MODES[self.ser_mode.get()]))
        self.ser_app_cb = labeled(sf, "A", self.ser_app, 9, row=1, col=2, values=[])
        self.ser_dev_cb = labeled(sf, "B", self.ser_dev, 9, row=1, col=4, values=[])
        labeled(sf, "Baud", self.ser_baud, 8, row=1, col=6,
                values=["9600", "19200", "38400", "57600", "115200", "230400", "460800", "921600"])
        self._ser_help = tk.StringVar(value=SERIAL_MODES["listen"])
        ttk.Label(sf, textvariable=self._ser_help, foreground="gray").grid(
            row=2, column=0, columnspan=8, sticky="w", **PAD)
        bf = ttk.Frame(sf)
        bf.grid(row=3, column=0, columnspan=8, sticky="w")
        ttk.Button(bf, text="Add", command=self._add_serial).pack(side="left", **PAD)
        ttk.Button(bf, text="Remove", command=lambda: [self.ser_tv.delete(i) for i in self.ser_tv.selection()]).pack(side="left", **PAD)
        ttk.Button(bf, text="Refresh COM ports", command=self._refresh_com).pack(side="left", **PAD)

        opt = ttk.LabelFrame(f, text="Options")
        opt.pack(fill="x", **PAD)
        self.cap_backend, self.cap_hubmon = tk.StringVar(value="bridge"), tk.StringVar()
        self.cap_gap, self.cap_rsec, self.cap_rmb = tk.StringVar(), tk.StringVar(value="0"), tk.StringVar(value="0")
        labeled(opt, "Serial backend", self.cap_backend, 9, values=["bridge", "hub4com"])
        labeled(opt, "hub4com monitors", self.cap_hubmon, 22, col=2)
        labeled(opt, "Frame gap ms (blank=auto)", self.cap_gap, 6, col=4)
        labeled(opt, "New file every s", self.cap_rsec, 6, row=1)
        labeled(opt, "…or every MB", self.cap_rmb, 6, row=1, col=2)
        self.cap_echo = tk.BooleanVar(value=True)
        ttk.Checkbutton(opt, text="Show serial frames live", variable=self.cap_echo).grid(row=1, column=4, columnspan=2, sticky="w", **PAD)
        self.cap_one = tk.BooleanVar(value=True)
        ttk.Checkbutton(opt, text="Everything in one file (capture_all.pcapng)", variable=self.cap_one).grid(row=2, column=0, columnspan=4, sticky="w", **PAD)
        self.cap_ev, self.cap_ev_echo = tk.BooleanVar(value=False), tk.BooleanVar(value=True)
        self.cap_ev_logs = tk.StringVar(value="System,Application")
        ttk.Checkbutton(opt, text="Windows events", variable=self.cap_ev).grid(row=3, column=0, sticky="w", **PAD)
        ttk.Entry(opt, textvariable=self.cap_ev_logs, width=30).grid(row=3, column=1, columnspan=2, sticky="we", **PAD)
        ttk.Checkbutton(opt, text="Show events live", variable=self.cap_ev_echo).grid(row=3, column=3, columnspan=2, sticky="w", **PAD)
        ttk.Label(opt, foreground="gray", text="Logs, comma list: System, Application, pnp (devices added/removed), "
                  "usb (USB connects; off in Windows by default), Security (admin), or any log name. "
                  "Saved as events_*.pcapng + events.jsonl, read-only.").grid(row=4, column=0, columnspan=8, sticky="w", **PAD)
        self.cap_max_gb, self.cap_max_stop = tk.StringVar(value="10"), tk.BooleanVar(value=True)
        labeled(opt, "Size limit GB (0 = none)", self.cap_max_gb, 6, row=5)
        ttk.Checkbutton(opt, text="Stop capture at the limit (unticked: only warn)",
                        variable=self.cap_max_stop).grid(row=5, column=2, columnspan=4, sticky="w", **PAD)

        run = ttk.Frame(f)
        run.pack(fill="x", **PAD)
        self.cap_start = ttk.Button(run, text="● Start capture", command=self._start_capture)
        self.cap_start.pack(side="left", **PAD)
        self.cap_stop = ttk.Button(run, text="■ Stop", command=self._stop_capture, state="disabled")
        self.cap_stop.pack(side="left", **PAD)
        self.marker = tk.StringVar()
        ttk.Label(run, text="Marker").pack(side="left", padx=(24, 4))
        me = ttk.Entry(run, textvariable=self.marker, width=28)
        me.pack(side="left")
        me.bind("<Return>", lambda _e: self._add_marker())
        self.cap_mark_btn = ttk.Button(run, text="Add marker", command=self._add_marker, state="disabled")
        self.cap_mark_btn.pack(side="left", **PAD)
        self.cap_info = tk.StringVar(value="idle")
        ttk.Label(run, textvariable=self.cap_info).pack(side="right", **PAD)
        self.cap_log = LogBox(f)
        self.cap_log.pack(fill="both", expand=True, **PAD)

    def _refresh_ifaces(self) -> None:
        def done(items):
            self._ifaces = items or []
            self.iface_list.delete(0, "end")
            for name, label, kind in self._ifaces:
                self.iface_list.insert("end", f"[{kind.upper()}] {label}")
            coms = [n for n, _l, k in self._ifaces if k == "com"]
            for cb in (self.ser_app_cb, self.ser_dev_cb):
                cb.configure(values=coms)
            if not any(k == "eth" for _n, _l, k in self._ifaces):
                self.bg(self.cap_log, self._explain_no_eth)
            self.bg(self.cap_log, self._explain_com)
        self.bg(self.cap_log, lambda log: self.load_interfaces(), done)

    @staticmethod
    def _explain_no_eth(log) -> None:
        problem = tools.capture_problem()
        log(f"no Ethernet interfaces: {problem}" if problem else "no Ethernet interfaces found")

    @staticmethod
    def _explain_com(log) -> None:
        problem = tools.com0com_problem()
        if problem:
            log(problem)

    def _refresh_com(self) -> None:
        def work(log):
            ports = tools.list_com_ports()
            for p in ports:
                log(f"[com] {p['device']}  {p['description']}")
            if not ports:
                log("COM ports: (none)")
            problem = tools.com0com_problem()
            if problem:
                log(problem)
            return [p["device"] for p in ports]

        def done(devices):
            for cb in (self.ser_app_cb, self.ser_dev_cb):
                cb.configure(values=devices or [])
        self.bg(self.cap_log, work, done)

    def _select_kind(self, kind: str) -> None:
        if not self._ifaces:
            self.cap_log.append("press Refresh interfaces first")
        for i, (name, label, k) in enumerate(self._ifaces):
            if k == kind and not (kind == "eth" and "loopback" in (name + label).lower()):
                self.iface_list.selection_set(i)

    def _add_serial(self) -> None:
        mode = self.ser_mode.get()
        a, d, b = self.ser_app.get().strip(), self.ser_dev.get().strip(), self.ser_baud.get().strip()
        if mode == "listen":
            d = ""
        if not (a and (d or mode == "listen") and b.isdigit()):
            messagebox.showwarning("BusTap", f"{mode}: {SERIAL_MODES[mode]}, and a numeric baud.")
            return
        self.ser_tv.insert("", "end", values=(mode, a, d, b))

    def _start_capture(self) -> None:
        from .session import ComSpec, SerialSpec, Session, SizeLimit
        picked = [self._ifaces[i] for i in self.iface_list.curselection()]
        eth = [i for i in picked if i[2] in ("eth", "usb")]
        coms = [i[0] for i in picked if i[2] == "com"]
        serials = [self.ser_tv.item(i, "values") for i in self.ser_tv.get_children()]
        taken = {c.upper() for c in coms}       # a port picked in the list is not opened twice
        serials = [x for x in serials if not (x[0] == "listen" and x[1].upper() in taken)]
        baud = self.com_baud.get().strip()
        if coms and not baud.isdigit():
            messagebox.showwarning("BusTap", "COM baud must be a number.")
            return
        from .winevent import parse_logs
        ev_logs = parse_logs([self.cap_ev_logs.get()]) if self.cap_ev.get() else []
        if not eth and not coms and not serials and not ev_logs:
            messagebox.showwarning("BusTap", "Pick at least one interface, add a serial tap, or tick Windows events.")
            return
        try:
            rsec, rmb = int(self.cap_rsec.get() or 0), int(self.cap_rmb.get() or 0)
            gap = float(self.cap_gap.get()) if self.cap_gap.get().strip() else None
            limit = SizeLimit(float(self.cap_max_gb.get().strip() or 0), self.cap_max_stop.get())
        except ValueError:
            messagebox.showwarning("BusTap", "Rotation, gap and size limit must be numbers.")
            return
        log = self.logger(self.cap_log)
        if self.cap_one.get() and (rsec or rmb):
            messagebox.showwarning("BusTap", "One file and new-file-every-s/MB don't mix: set rotation to 0.")
            return
        s = Session(self.sessions_root.get(), self.cap_name.get() or "session", log=log,
                    one_file=self.cap_one.get())
        s.start()
        try:
            for name, label, kind in eth:
                s.add_dumpcap(name, kind, rsec, rmb, tools.friendly(label))
            for port in coms:
                s.add_serial_direct(ComSpec(f"{port}@{baud}"), gap, rsec, rmb, self.cap_echo.get())
            for mode, app, dev, baud in serials:
                if mode == "listen":
                    s.add_serial_direct(ComSpec(f"{app}@{baud}"), gap, rsec, rmb, self.cap_echo.get())
                    continue
                if mode == "tap":
                    s.add_serial_direct(ComSpec(f"{app}+{dev}@{baud}"), gap, rsec, rmb, self.cap_echo.get())
                    continue
                spec = SerialSpec(f"{app}:{dev}@{baud}")
                if self.cap_backend.get() == "hub4com":
                    s.add_serial_hub4com(spec, self.cap_hubmon.get(), gap, rsec, rmb, self.cap_echo.get())
                else:
                    s.add_serial_bridge(spec, gap, rsec, rmb, self.cap_echo.get())
            if ev_logs:
                s.add_events(ev_logs, rsec, rmb, self.cap_ev_echo.get())
            s.save()
        except BaseException as e:  # noqa: BLE001
            s.stop()
            messagebox.showerror("BusTap", f"Could not start capture:\n{e}")
            return
        self.capture_session, self.cap_limit, self.cap_size = s, limit, s.size_bytes()
        log(f"capturing -> {s.dir}")
        self.cap_start.configure(state="disabled")
        self.cap_stop.configure(state="normal")
        self.cap_mark_btn.configure(state="normal")
        self.status.set("capturing")
        self._tick_capture()

    def _tick_capture(self) -> None:
        s = self.capture_session
        if not s:
            return
        dead = [p for p in s.procs if p.poll() is not None]
        if dead:
            err = dead[0].stderr.read().decode(errors="replace") if dead[0].stderr else ""
            self.cap_log.append(f"error: a capture process exited: {err.strip()[:500]}")
            self._stop_capture()
            return
        if self.cap_limit.due() or self.cap_limit.limit <= 0:
            self.cap_size = s.size_bytes()
            msg, stop = self.cap_limit.check(self.cap_size)
            if msg:
                self.cap_log.append(msg)
                self.status.set(msg)
            if stop:
                s.meta["stopped_by"] = "size limit"
                self._stop_capture()
                return
        el = int(time.time() - s.meta["started"])
        frames = sum(w._w.packets if w._w else 0 for w in s.writers)
        self.cap_info.set(f"{el // 60:02d}:{el % 60:02d}  ·  {self.cap_size / 1e9:.2f} GB  ·  serial frames in current file: {frames}")
        self.after(500, self._tick_capture)

    def _stop_capture(self) -> None:
        s, self.capture_session = self.capture_session, None
        if not s:
            return
        self.cap_stopping = True
        self.cap_stop.configure(state="disabled")
        self.cap_mark_btn.configure(state="disabled")
        self.cap_info.set("saving…")
        log = self.logger(self.cap_log)

        def finish(error: str) -> None:
            self.cap_stopping = False
            self.cap_start.configure(state="normal")
            self.cap_info.set("idle")
            self.status.set(error or f"saved {s.dir}")
            self.refresh_sessions()

        def work() -> None:     # merging gigabytes takes minutes: never on the Tk thread
            error = ""
            try:
                s.stop()
                log(f"stopped. files: {', '.join(s.meta['files']) or '(none)'}")
            except BaseException as e:  # noqa: BLE001
                error = f"error while saving the capture: {e}"
                log(error)
            self.ui(lambda: finish(error))
        threading.Thread(target=work, daemon=True).start()

    def _add_marker(self) -> None:
        if not self.capture_session:
            return
        label = self.marker.get().strip() or time.strftime("mark %H:%M:%S")
        self.capture_session.mark(label)
        self.cap_log.append(f"marker '{label}'")
        self.marker.set("")

    # ------------------------------------------------------------ Sessions
    def _tab_sessions(self, f: ttk.Frame) -> None:
        top = ttk.Frame(f)
        top.pack(fill="x")
        browse_row(top, "Sessions folder", self.sessions_root, 0, mode="dir")
        ttk.Button(top, text="Refresh", command=self.refresh_sessions).grid(row=0, column=5, **PAD)

        pan = ttk.PanedWindow(f, orient="horizontal")
        pan.pack(fill="both", expand=True, **PAD)
        left = ttk.Frame(pan)
        cols = ("name", "started", "files", "markers")
        self.sess_tv = ttk.Treeview(left, columns=cols, show="headings", height=10)
        for c, w in zip(cols, (220, 160, 50, 60)):
            self.sess_tv.heading(c, text=c.capitalize())
            self.sess_tv.column(c, width=w)
        self.sess_tv.pack(fill="both", expand=True)
        self.sess_tv.bind("<<TreeviewSelect>>", lambda _e: self._show_session())
        pan.add(left, weight=1)

        right = ttk.Frame(pan)
        ttk.Label(right, text="Files (double-click opens in Wireshark)").pack(anchor="w")
        self.sess_files = tk.Listbox(right, height=6, exportselection=False)
        self.sess_files.pack(fill="both", expand=True)
        self.sess_files.bind("<Double-Button-1>", lambda _e: self._open_wireshark())
        ttk.Label(right, text="Markers").pack(anchor="w")
        self.sess_marks = tk.Listbox(right, height=5, exportselection=False)
        self.sess_marks.pack(fill="both", expand=True)
        pan.add(right, weight=1)

        act = ttk.LabelFrame(f, text="Partition and export the selected session")
        act.pack(fill="x", **PAD)
        self.split_sec = tk.StringVar(value="60")
        labeled(act, "Split every s", self.split_sec, 6)
        ttk.Button(act, text="Split", command=self._split).grid(row=0, column=2, **PAD)
        self.slice_from, self.slice_to = tk.StringVar(), tk.StringVar()
        self.slice_from_cb = labeled(act, "Slice from", self.slice_from, 16, col=3, values=[])
        self.slice_to_cb = labeled(act, "to", self.slice_to, 16, col=5, values=[])
        ttk.Button(act, text="Slice", command=self._slice).grid(row=0, column=7, **PAD)
        ttk.Label(act, text="marker · +sec · ISO; blank = start/end").grid(row=0, column=8, sticky="w")

        self.exp_csv, self.exp_json, self.exp_hex = tk.BooleanVar(value=True), tk.BooleanVar(), tk.BooleanVar(value=True)
        self.exp_decode, self.exp_merge = tk.BooleanVar(), tk.BooleanVar()
        ef = ttk.Frame(act)
        ef.grid(row=1, column=0, columnspan=9, sticky="w")
        ttk.Label(ef, text="Export:").pack(side="left", **PAD)
        for t, v in (("CSV", self.exp_csv), ("JSON", self.exp_json), ("Hex dump", self.exp_hex),
                     ("Decode with tshark", self.exp_decode), ("Merged timeline (mergecap)", self.exp_merge)):
            ttk.Checkbutton(ef, text=t, variable=v).pack(side="left", **PAD)
        ttk.Button(ef, text="Export", command=self._export).pack(side="left", **PAD)
        ttk.Button(ef, text="Open folder", command=lambda: self._sel_session() and open_path(self._sel_session())).pack(side="left", **PAD)
        self.sess_log = LogBox(f, )
        self.sess_log.configure(height=7)
        self.sess_log.pack(fill="both", expand=True, **PAD)
        self.after(300, self.refresh_sessions)

    def refresh_sessions(self) -> None:
        from .session import list_captures, read_markers
        root = self.sessions_root.get()
        self.sess_tv.delete(*self.sess_tv.get_children())
        if not os.path.isdir(root):
            return
        for d in sorted(os.listdir(root), reverse=True):
            p = os.path.join(root, d)
            meta = os.path.join(p, "session.json")
            if not os.path.isfile(meta):
                continue
            try:
                m = json.load(open(meta))
            except (OSError, ValueError):
                continue
            self.sess_tv.insert("", "end", iid=p, values=(d, m.get("started_iso", "")[:19].replace("T", " "),
                                                         len(list_captures(p)), len(read_markers(p))))

    def _sel_session(self) -> Optional[str]:
        sel = self.sess_tv.selection()
        return sel[0] if sel else None

    def _show_session(self) -> None:
        from .session import list_captures, read_markers
        d = self._sel_session()
        if not d:
            return
        self.sess_files.delete(0, "end")
        for fn in list_captures(d):
            size = os.path.getsize(os.path.join(d, fn))
            self.sess_files.insert("end", f"{fn}   ({size / 1024:.0f} KB)")
        self.sess_marks.delete(0, "end")
        labels = []
        for m in read_markers(d):
            self.sess_marks.insert("end", f"{m.get('iso', '')[11:23]}  {m['label']}")
            labels.append(m["label"])
        for cb in (self.slice_from_cb, self.slice_to_cb):
            cb.configure(values=labels)

    def _need_session(self) -> Optional[str]:
        d = self._sel_session()
        if not d:
            messagebox.showinfo("BusTap", "Select a session first.")
        return d

    def _split(self) -> None:
        from .session import split_session
        d = self._need_session()
        if d:
            sec = float(self.split_sec.get() or 60)
            self.bg(self.sess_log, lambda log: [log(p) for p in split_session(d, sec)] and None,
                    label="split")

    def _slice(self) -> None:
        from .session import slice_session
        d = self._need_session()
        if d:
            a, b = self.slice_from.get().strip() or None, self.slice_to.get().strip() or None
            self.bg(self.sess_log, lambda log: log(f"slice -> {slice_session(d, a, b)}"), label="slice")

    def _export(self) -> None:
        from .export import export_file, merge
        from .session import list_captures
        d = self._need_session()
        if not d:
            return
        fmts = [n for n, v in (("csv", self.exp_csv), ("json", self.exp_json), ("hex", self.exp_hex)) if v.get()]
        decode, do_merge = self.exp_decode.get(), self.exp_merge.get()

        def work(log):
            files = [os.path.join(d, f) for f in list_captures(d)]
            out = os.path.join(d, "exports")
            for fmt in fmts:
                for f in files:
                    log(export_file(f, fmt, out, decode and fmt != "hex"))
            if do_merge:
                log(merge(files, os.path.join(out, "merged.pcapng")))
            log(f"exports in {out}")
        self.bg(self.sess_log, work, label="export")

    def _open_wireshark(self) -> None:
        d, sel = self._sel_session(), self.sess_files.curselection()
        if not (d and sel):
            return
        fn = self.sess_files.get(sel[0]).split("   (")[0]
        path = os.path.join(d, fn)
        ws = tools.find("Wireshark")
        if ws:
            subprocess.Popen([ws, path])
        else:
            open_path(path)

    # ------------------------------------------------------------ Replay
    def _tab_replay(self, f: ttk.Frame) -> None:
        g = ttk.Frame(f)
        g.pack(fill="x")
        self.rp_file = tk.StringVar()
        browse_row(g, "Capture file", self.rp_file, 0)
        self.rp_mode = tk.StringVar(value="serial")
        mf = ttk.Frame(g)
        mf.grid(row=1, column=0, columnspan=5, sticky="w")
        ttk.Radiobutton(mf, text="Serial frames → COM port", value="serial", variable=self.rp_mode).pack(side="left", **PAD)
        ttk.Radiobutton(mf, text="TCP payloads → host:port", value="tcp", variable=self.rp_mode).pack(side="left", **PAD)

        sf = ttk.LabelFrame(f, text="Serial")
        sf.pack(fill="x", **PAD)
        self.rp_port, self.rp_baud, self.rp_dir, self.rp_iface = (tk.StringVar(), tk.StringVar(value="115200"),
                                                                   tk.StringVar(value="tx"), tk.StringVar())
        self.rp_port_cb = labeled(sf, "Port", self.rp_port, 10, values=[])
        labeled(sf, "Baud", self.rp_baud, 8, col=2)
        labeled(sf, "Send", self.rp_dir, 5, col=4, values=["tx", "rx"])
        ttk.Label(sf, text="tx = act as the app · rx = act as the device").grid(row=0, column=6, sticky="w")
        labeled(sf, "Only port name", self.rp_iface, 10, row=1)
        ttk.Button(sf, text="Refresh ports", command=lambda: self.rp_port_cb.configure(values=self.com_ports())).grid(row=1, column=2, **PAD)

        tf = ttk.LabelFrame(f, text="TCP")
        tf.pack(fill="x", **PAD)
        self.rp_sport, self.rp_sip, self.rp_to = tk.StringVar(value="502"), tk.StringVar(), tk.StringVar(value="127.0.0.1:502")
        labeled(tf, "Server port in capture", self.rp_sport, 7)
        labeled(tf, "Server IP (optional)", self.rp_sip, 14, col=2)
        labeled(tf, "Send to host:port", self.rp_to, 20, col=4)

        rf = ttk.Frame(f)
        rf.pack(fill="x", **PAD)
        self.rp_speed, self.rp_timeout = tk.StringVar(value="1.0"), tk.StringVar(value="1.0")
        labeled(rf, "Speed ×", self.rp_speed, 5)
        labeled(rf, "Reply timeout s", self.rp_timeout, 5, col=2)
        ttk.Button(rf, text="▶ Replay", command=self._replay).grid(row=0, column=4, **PAD)
        self.rp_result = tk.StringVar()
        ttk.Label(rf, textvariable=self.rp_result, font=("Segoe UI", 10, "bold")).grid(row=0, column=5, **PAD)
        self.rp_log = LogBox(f)
        self.rp_log.pack(fill="both", expand=True, **PAD)

    def _replay(self) -> None:
        from . import replay
        path = self.rp_file.get()
        if not os.path.isfile(path):
            messagebox.showwarning("BusTap", "Pick a capture file.")
            return
        try:
            speed, tmo = float(self.rp_speed.get()), float(self.rp_timeout.get())
            mode = self.rp_mode.get()
            if mode == "serial":
                port, baud = self.rp_port.get().strip(), int(self.rp_baud.get())
                if not port:
                    raise ValueError("give a port")
                d, iface = self.rp_dir.get(), self.rp_iface.get().strip() or None
                fn = lambda log: replay.replay_serial(path, port, baud, d, speed, iface, tmo, log)
            else:
                sport, sip, to = int(self.rp_sport.get()), self.rp_sip.get().strip() or None, self.rp_to.get().strip()
                fn = lambda log: replay.replay_tcp(path, sport, to, speed, sip, tmo, log)
        except ValueError as e:
            messagebox.showwarning("BusTap", f"Check the replay settings: {e}")
            return
        self.rp_log.clear()
        self.rp_result.set("running…")

        def done(st):
            if st:
                self.rp_result.set(f"{st['match']} match · {st['mismatch']} diff · {st['steps']} steps")
            else:
                self.rp_result.set("failed — see log")
        self.bg(self.rp_log, fn, done, label="replay")

    # ------------------------------------------------------------ Simulate
    def _tab_simulate(self, f: ttk.Frame) -> None:
        src = ttk.LabelFrame(f, text="What the device answers")
        src.pack(fill="x", **PAD)
        self.sm_src = tk.StringVar(value="learn")
        self.sm_learn, self.sm_rules, self.sm_handler = tk.StringVar(), tk.StringVar(), tk.StringVar()
        self.sm_lport, self.sm_liface = tk.StringVar(), tk.StringVar()
        ttk.Radiobutton(src, text="Learn from capture", value="learn", variable=self.sm_src).grid(row=0, column=0, sticky="w", **PAD)
        ttk.Entry(src, textvariable=self.sm_learn, width=50).grid(row=0, column=1, columnspan=3, sticky="we", **PAD)
        ttk.Button(src, text="Browse…", command=lambda: self._pick(self.sm_learn)).grid(row=0, column=4, **PAD)
        ttk.Label(src, text="TCP server port (blank = serial)").grid(row=1, column=1, sticky="e")
        ttk.Entry(src, textvariable=self.sm_lport, width=7).grid(row=1, column=2, sticky="w", **PAD)
        ttk.Button(src, text="Whole session…", command=self._pick_sim_session).grid(row=1, column=4, **PAD)
        self.sm_map = tk.StringVar()
        ttk.Label(src, text="Session: recorded=port").grid(row=1, column=5, sticky="e")
        ttk.Entry(src, textvariable=self.sm_map, width=22).grid(row=1, column=6, sticky="w", **PAD)
        ttk.Radiobutton(src, text="Rules file (JSON)", value="rules", variable=self.sm_src).grid(row=2, column=0, sticky="w", **PAD)
        ttk.Entry(src, textvariable=self.sm_rules, width=50).grid(row=2, column=1, columnspan=3, sticky="we", **PAD)
        ttk.Button(src, text="Browse…", command=lambda: self._pick(self.sm_rules, (("Rules", "*.json"),))).grid(row=2, column=4, **PAD)
        ttk.Radiobutton(src, text="Handler only", value="none", variable=self.sm_src).grid(row=3, column=0, sticky="w", **PAD)
        ttk.Label(src, text="Python handler (optional, tried first)").grid(row=4, column=0, sticky="w", **PAD)
        ttk.Entry(src, textvariable=self.sm_handler, width=50).grid(row=4, column=1, columnspan=3, sticky="we", **PAD)
        ttk.Button(src, text="Browse…", command=lambda: self._pick(self.sm_handler, (("Python", "*.py"),))).grid(row=4, column=4, **PAD)
        ttk.Button(src, text="Save learned rules as…", command=self._save_rules).grid(row=0, column=5, **PAD)

        tr = ttk.LabelFrame(f, text="Where it answers")
        tr.pack(fill="x", **PAD)
        self.sm_tr = tk.StringVar(value="serial")
        self.sm_port, self.sm_baud = tk.StringVar(), tk.StringVar(value="115200")
        self.sm_listen, self.sm_connect = tk.StringVar(value="0.0.0.0:502"), tk.StringVar(value="127.0.0.1:5555")
        ttk.Radiobutton(tr, text="COM port", value="serial", variable=self.sm_tr).grid(row=0, column=0, sticky="w", **PAD)
        self.sm_port_cb = ttk.Combobox(tr, textvariable=self.sm_port, width=10, postcommand=lambda: self.sm_port_cb.configure(values=self.com_ports()))
        self.sm_port_cb.grid(row=0, column=1, **PAD)
        ttk.Button(tr, text="All", width=4, command=lambda: (self.sm_tr.set("serial"), self.sm_port.set("all"))).grid(row=0, column=8, **PAD)
        ttk.Label(tr, text="COM: one port, COM11,COM12 or all", foreground="gray").grid(row=2, column=4, columnspan=4, sticky="w", **PAD)
        ttk.Label(tr, text="Baud").grid(row=0, column=2)
        ttk.Entry(tr, textvariable=self.sm_baud, width=8).grid(row=0, column=3, **PAD)
        ttk.Radiobutton(tr, text="TCP listen", value="listen", variable=self.sm_tr).grid(row=1, column=0, sticky="w", **PAD)
        ttk.Entry(tr, textvariable=self.sm_listen, width=20).grid(row=1, column=1, columnspan=2, sticky="w", **PAD)
        ttk.Radiobutton(tr, text="TCP connect (VirtualBox UART)", value="connect", variable=self.sm_tr).grid(row=2, column=0, sticky="w", **PAD)
        ttk.Entry(tr, textvariable=self.sm_connect, width=20).grid(row=2, column=1, columnspan=2, sticky="w", **PAD)
        self.sm_gap, self.sm_record = tk.StringVar(), tk.StringVar()
        ttk.Label(tr, text="Frame gap ms").grid(row=0, column=4, sticky="e")
        ttk.Entry(tr, textvariable=self.sm_gap, width=6).grid(row=0, column=5, **PAD)
        ttk.Label(tr, text="Record to").grid(row=1, column=4, sticky="e")
        ttk.Entry(tr, textvariable=self.sm_record, width=30).grid(row=1, column=5, columnspan=2, **PAD)
        ttk.Button(tr, text="…", width=3, command=lambda: self._pick(self.sm_record, save=True)).grid(row=1, column=7)

        rf = ttk.Frame(f)
        rf.pack(fill="x", **PAD)
        self.sm_start = ttk.Button(rf, text="▶ Start device", command=self._start_sim)
        self.sm_start.pack(side="left", **PAD)
        self.sm_stop = ttk.Button(rf, text="■ Stop", command=self._stop_sim, state="disabled")
        self.sm_stop.pack(side="left", **PAD)
        self.sm_stats = tk.StringVar(value="stopped")
        ttk.Label(rf, textvariable=self.sm_stats).pack(side="left", padx=20)
        self.sm_log = LogBox(f)
        self.sm_log.pack(fill="both", expand=True, **PAD)

    def _pick(self, var: tk.StringVar, filetypes=(("Captures", "*.pcapng *.pcap"), ("All files", "*.*")),
              save: bool = False) -> None:
        p = (filedialog.asksaveasfilename(defaultextension=".pcapng", filetypes=filetypes) if save
             else filedialog.askopenfilename(filetypes=filetypes))
        if p:
            var.set(p)

    def _pick_sim_session(self) -> None:
        d = filedialog.askdirectory(initialdir=self.sessions_root.get())
        if d:
            self.sm_src.set("learn")
            self.sm_learn.set(d)

    def _sim_is_session(self) -> bool:
        return self.sm_src.get() == "learn" and os.path.isdir(self.sm_learn.get())

    def _sim_rules(self) -> dict:
        from . import simulate as sim
        src = self.sm_src.get()
        if self._sim_is_session():
            return sim.learn_session(self.sm_learn.get())
        if src == "learn":
            if not os.path.isfile(self.sm_learn.get()):
                raise ValueError("pick a capture (or a session folder) to learn from")
            port = int(self.sm_lport.get()) if self.sm_lport.get().strip() else None
            return sim.learn(self.sm_learn.get(), port)
        if src == "rules":
            return sim.load_rules(self.sm_rules.get())
        return {"rules": []}

    def _save_rules(self) -> None:
        try:
            rules = self._sim_rules()
        except (ValueError, OSError) as e:
            messagebox.showwarning("BusTap", str(e))
            return
        p = filedialog.asksaveasfilename(defaultextension=".json", filetypes=(("Rules", "*.json"),))
        if p:
            with open(p, "w", encoding="utf-8") as fh:
                json.dump(rules, fh, indent=2)
            n = len(rules["rules"]) if "rules" in rules else sum(len(d["rules"]) for d in rules.values())
            self.sm_log.append(f"saved {n} rules to {p}")

    def _start_sim(self) -> None:
        from . import simulate as sim
        log = self.logger(self.sm_log)
        fleet = sim.Fleet(log=log)
        handler = self.sm_handler.get().strip() or None
        gap = float(self.sm_gap.get()) if self.sm_gap.get().strip() else None
        record = self.sm_record.get().strip() or None
        try:
            rules = self._sim_rules()
            if self._sim_is_session():
                mapping = dict(m.strip().split("=", 1) for m in self.sm_map.get().split(",") if "=" in m)
                for name, d in rules.items():
                    port = mapping.get(name, name if "+" not in name else None)
                    if port:
                        fleet.add(sim.Device(d, handler), "serial", port, d["baud"], gap,
                                  sim.record_path(record, port, len(rules) > 1))
                summary = ", ".join(f"{n}: {len(d['rules'])} rules" for n, d in rules.items())
            else:
                tr = self.sm_tr.get()
                if tr == "serial":
                    targets = [("serial", p, b) for p, b in
                               sim.serial_targets([self.sm_port.get()], int(self.sm_baud.get()))]
                else:
                    t = (self.sm_listen if tr == "listen" else self.sm_connect).get().strip()
                    targets = [(tr, t, None)] if t else []
                for kind, target, baud in targets:
                    fleet.add(sim.Device(rules, handler), kind, target, baud, gap,
                              sim.record_path(record, target, len(targets) > 1))
                summary = f"{len(rules.get('rules', []))} rules loaded"
        except (Exception, SystemExit) as e:  # noqa: BLE001
            messagebox.showwarning("BusTap", f"Cannot start the device: {e}")
            return
        if not fleet.items:
            messagebox.showwarning("BusTap", "Give a port or address (or a session with mapped ports).")
            return
        self.sm_log.clear()
        self.sm_log.append(f"{summary} · {len(fleet.items)} port(s)")
        self.sim = fleet
        fleet.start()
        self.bg(self.sm_log, lambda _log: fleet.wait(), lambda _r: self._sim_ended(fleet))
        self.sm_start.configure(state="disabled")
        self.sm_stop.configure(state="normal")
        self._tick_sim()

    def _tick_sim(self) -> None:
        if self.sim:
            st = self.sim.stats
            self.sm_stats.set(f"running · {st['requests']} requests · {st['replied']} replied · {st['unmatched']} unmatched")
            self.after(500, self._tick_sim)

    def _stop_sim(self) -> None:
        if self.sim:
            self.sim.stop()

    def _sim_ended(self, s) -> None:
        if self.sim is s:
            st = s.stats
            self.sim = None
            self.sm_stats.set(f"stopped · {st['requests']} requests · {st['replied']} replied")
            self.sm_start.configure(state="normal")
            self.sm_stop.configure(state="disabled")

    # ------------------------------------------------------------ Connect
    def _tab_connect(self, f: ttk.Frame) -> None:
        from . import connect as c
        ttk.Label(f, text="These change Windows settings: run BusTap as administrator.",
                  foreground="#8a5a00").pack(anchor="w", **PAD)
        cf = ttk.LabelFrame(f, text="com0com virtual COM pair")
        cf.pack(fill="x", **PAD)
        self.cc_a, self.cc_b, self.cc_rm = tk.StringVar(value="COM10"), tk.StringVar(value="COM11"), tk.StringVar()
        labeled(cf, "Port A", self.cc_a, 8)
        labeled(cf, "Port B", self.cc_b, 8, col=2)
        ttk.Button(cf, text="Create pair", command=lambda: self.bg(self.cn_log, lambda log: log(
            c.com0com_pair(self.cc_a.get().strip(), self.cc_b.get().strip())))).grid(row=0, column=4, **PAD)
        ttk.Button(cf, text="List pairs", command=lambda: self.bg(self.cn_log, lambda log: log(c.com0com_list()))).grid(row=0, column=5, **PAD)
        labeled(cf, "Remove pair #", self.cc_rm, 4, col=6)
        ttk.Button(cf, text="Remove", command=lambda: self.bg(self.cn_log, lambda log: log(
            c.com0com_remove(int(self.cc_rm.get()))))).grid(row=0, column=8, **PAD)

        vf = ttk.LabelFrame(f, text="VirtualBox VM serial port (VM must be powered off)")
        vf.pack(fill="x", **PAD)
        self.vm_name, self.vm_uart, self.vm_mode, self.vm_target = (tk.StringVar(), tk.StringVar(value="1"),
                                                                    tk.StringVar(value="tcpserver"), tk.StringVar(value="5555"))
        self.vm_cb = labeled(vf, "VM", self.vm_name, 20, values=[])
        labeled(vf, "UART", self.vm_uart, 3, col=2, values=["1", "2", "3", "4"])
        labeled(vf, "Mode", self.vm_mode, 10, col=4, values=["tcpserver", "tcpclient", "server", "client", "device", "off"])
        labeled(vf, "Port / address", self.vm_target, 18, col=6)
        ttk.Label(vf, text=r"tcpserver: 5555 · tcpclient: host:port · server/client: \\.\pipe\name · device: COM10").grid(row=1, column=0, columnspan=8, sticky="w", **PAD)

        def vms(log):
            names = re.findall(r'^"(.+?)"', c.vbox_list(), re.M)
            self.ui(lambda: self.vm_cb.configure(values=names))
            log(f"VMs: {', '.join(names) or '(none)'}")
        ttk.Button(vf, text="Find VMs", command=lambda: self.bg(self.cn_log, vms)).grid(row=0, column=8, **PAD)
        ttk.Button(vf, text="Apply", command=lambda: self.bg(self.cn_log, lambda log: log(
            c.vbox_uart(self.vm_name.get(), int(self.vm_uart.get()), self.vm_mode.get(), self.vm_target.get()) or "applied"))
        ).grid(row=0, column=9, **PAD)

        nf = ttk.LabelFrame(f, text="Extra IP on a network card (so a simulator can use the device's address)")
        nf.pack(fill="x", **PAD)
        self.ip_nic, self.ip_cidr = tk.StringVar(value="Ethernet 2"), tk.StringVar(value="192.168.0.11/24")
        labeled(nf, "Network card", self.ip_nic, 18)
        labeled(nf, "IP/prefix", self.ip_cidr, 18, col=2)
        ttk.Button(nf, text="Add IP", command=lambda: self.bg(self.cn_log, lambda log: log(
            c.ip_alias(self.ip_nic.get(), self.ip_cidr.get())))).grid(row=0, column=4, **PAD)
        ttk.Button(nf, text="Remove IP", command=lambda: self.bg(self.cn_log, lambda log: log(
            c.ip_alias(self.ip_nic.get(), self.ip_cidr.get(), remove=True)))).grid(row=0, column=5, **PAD)
        self.cn_log = LogBox(f)
        self.cn_log.pack(fill="both", expand=True, **PAD)


def main() -> None:
    if tools.IS_WIN:
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:  # noqa: BLE001
            pass
    App().mainloop()
