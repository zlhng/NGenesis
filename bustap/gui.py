"""BusTap graphical front end (tkinter, stdlib only).

The GUI is a thin shell: every page is a form that builds a `bustap` command line and runs it
as a child process, so the CLI stays the single place where behaviour lives. The form
definitions (`PAGES`), `build_argv()` and `Runner` have no tkinter dependency and are tested
without a display.
"""
from __future__ import annotations

import os
import queue
import subprocess
import sys
import threading
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple, Union

Value = Union[str, bool]

# field kinds
TEXT, CHOICE, BOOL, FILE, DIR, SAVE = "text", "choice", "bool", "file", "dir", "save"
MULTI_SEP = ";"


@dataclass(frozen=True)
class Field:
    dest: str                       # key in the values dict
    label: str
    flag: Optional[str] = None      # None = positional argument
    kind: str = TEXT
    default: Value = ""
    choices: Tuple[str, ...] = ()
    required: bool = False
    multi: bool = False             # several values separated by ';' -> flag repeated
    hint: str = ""


@dataclass(frozen=True)
class Page:
    key: str
    group: str
    title: str
    prefix: Tuple[str, ...]         # sub-command words before the options
    fields: Tuple[Field, ...] = ()
    about: str = ""
    markers: bool = False           # accepts marker labels on stdin while running


_CAPTURE_FILE = Field("capture", "Capture file", kind=FILE, required=True, hint=".pcapng / .pcap")
_SESSION = Field("session", "Session folder", kind=DIR, required=True)
_SPEED = Field("speed", "Speed factor", "--speed", default="1.0")
_REPLY_TIMEOUT = Field("reply_timeout", "Reply timeout (s)", "--reply-timeout", default="1.0")

PAGES: Tuple[Page, ...] = (
    Page("doctor", "Setup", "Doctor", ("doctor",),
         (Field("json", "JSON output", "--json", BOOL, False),),
         "Check external tools, driver services and rights."),
    Page("list", "Setup", "List devices", ("list",),
         (Field("what", "What", "--what", default="ifaces,com,vms", hint="ifaces,com,vms"),),
         "Capture interfaces, COM ports, com0com pairs and VirtualBox VMs."),
    Page("service", "Setup", "Driver services", ("service",),
         (Field("action", "Action", kind=CHOICE, default="status", choices=("status", "start")),),
         "Npcap / USBPcap driver service state. 'start' changes the machine and asks first."),

    Page("connect_com0com", "Connect", "com0com pair", ("connect", "com0com"),
         (Field("pair", "Create pair", "--pair", hint="COM10,COM11"),
          Field("remove", "Remove pair number", "--remove", hint="N"),
          Field("no_emu_baud", "No baud-rate emulation", "--no-emu-baud", BOOL, False)),
         "Leave both fields empty to only list the existing pairs."),
    Page("connect_vm", "Connect", "VM serial port", ("connect", "vm"),
         (Field("vm", "VM name", "--vm", required=True),
          Field("uart", "UART", "--uart", CHOICE, "1", ("1", "2", "3", "4")),
          Field("mode", "Mode", "--mode", CHOICE, "tcpserver",
                ("tcpserver", "tcpclient", "server", "client", "device", "off"), required=True),
          Field("port", "TCP server port", "--port", hint="5555"),
          Field("address", "Address", "--address", hint=r"host:port, \\.\pipe\name or COM10")),
         "Wire a VirtualBox VM UART to TCP, a named pipe or a host COM port."),
    Page("connect_ip", "Connect", "IP alias", ("connect", "ip"),
         (Field("nic", "Network adapter", "--nic", required=True, hint="Ethernet 2"),
          Field("ip", "Address", "--ip", required=True, hint="192.168.0.11/24"),
          Field("remove", "Remove instead of add", "--remove", BOOL, False)),
         "Add or remove an extra IP address on an adapter (netsh)."),

    Page("capture", "Capture", "Record session", ("capture",),
         (Field("name", "Session name", "--name", default="session"),
          Field("out", "Sessions folder", "--out", DIR, "sessions"),
          Field("eth", "Ethernet interfaces", "--eth", multi=True, hint="Ethernet 2 ; 3"),
          Field("usb", "USB interfaces", "--usb", multi=True, hint=r"\\.\USBPcap1"),
          Field("serial", "Serial taps", "--serial", multi=True, hint="CNCB0:COM1@115200"),
          Field("serial_backend", "Serial backend", "--serial-backend", CHOICE, "bridge",
                ("bridge", "hub4com")),
          Field("hub_mon", "hub4com monitors", "--hub-mon", hint="CNCB1=COM21,CNCB2=COM22"),
          Field("gap_ms", "Frame gap (ms)", "--gap-ms", hint="default 3.5 char times"),
          Field("rotate_sec", "Rotate every (s)", "--rotate-sec", default="0"),
          Field("rotate_mb", "Rotate every (MB)", "--rotate-mb", default="0"),
          Field("duration", "Stop after (s)", "--duration", default="0"),
          Field("quiet", "Don't print serial frames", "--quiet", BOOL, False)),
         "Give at least one source. While it runs, type a label below to drop a marker.",
         markers=True),

    Page("mark", "Partition", "Add marker", ("mark",),
         (_SESSION, Field("label", "Label", required=True)),
         "Add a marker to a session (also works while it is being recorded)."),
    Page("slice", "Partition", "Slice window", ("slice",),
         (_SESSION,
          Field("frm", "From", "--from", hint="marker label, +sec, epoch or ISO time"),
          Field("to", "To", "--to", hint="marker label, +sec, epoch or ISO time")),
         "Copy a window between markers or times into slices/."),
    Page("split", "Partition", "Split by time", ("split",),
         (_SESSION, Field("every_sec", "Window length (s)", "--every-sec", required=True)),
         "Cut every capture of the session into fixed windows under split/."),

    Page("replay_serial", "Replay", "Serial", ("replay", "serial"),
         (_CAPTURE_FILE,
          Field("port", "Port", "--port", required=True, hint="COM1"),
          Field("baud", "Baud", "--baud", default="9600"),
          Field("dir", "Act as", "--dir", CHOICE, "tx", ("tx", "rx"),
                hint="tx = the app, rx = the device"),
          Field("iface", "Only port name", "--iface"),
          _SPEED, _REPLY_TIMEOUT),
         "Resend captured serial frames with their timing and compare the replies."),
    Page("replay_tcp", "Replay", "TCP", ("replay", "tcp"),
         (_CAPTURE_FILE,
          Field("server_port", "Server port in capture", "--server-port", required=True, hint="502"),
          Field("server_ip", "Server IP in capture", "--server-ip"),
          Field("to", "Connect to", "--to", required=True, hint="192.168.0.11:502"),
          _SPEED, _REPLY_TIMEOUT),
         "Resend captured TCP payloads on a new connection and compare the replies."),

    Page("export", "Export", "Export", ("export",),
         (Field("path", "Session folder", kind=DIR, required=True,
                hint="or type the path of one capture file"),
          Field("format", "Formats", "--format", default="csv", hint="csv,json,hex"),
          Field("decode", "Decode with tshark", "--decode", BOOL, False),
          Field("merge", "Also write merged.pcapng", "--merge", BOOL, False),
          Field("out", "Output folder", "--out", DIR, hint="default: <session>/exports")),
         "CSV / JSON / hex export and a merged timeline."),

    Page("simulate", "Simulate", "Simulate device", ("simulate",),
         (Field("serial", "Answer on serial port", "--serial", hint="COM11"),
          Field("baud", "Baud", "--baud", default="9600"),
          Field("listen", "or listen on", "--listen", hint="HOST:PORT"),
          Field("connect", "or connect to", "--connect", hint="HOST:PORT (VirtualBox tcpserver)"),
          Field("rules", "Rules file", "--rules", FILE, hint=".json"),
          Field("learn", "Learn from capture", "--learn", FILE),
          Field("server_port", "Server port (TCP learn)", "--server-port"),
          Field("iface", "Port name (serial learn)", "--iface"),
          Field("save_rules", "Save rules to", "--save-rules", SAVE),
          Field("handler", "Python handler", "--handler", FILE, hint="handle(request) -> reply"),
          Field("gap_ms", "Frame gap (ms)", "--gap-ms"),
          Field("record", "Record traffic to", "--record", SAVE, hint=".pcapng")),
         "Act as the device: answer from rules, a learned capture or a Python handler."),
)

PAGE_BY_KEY: Dict[str, Page] = {p.key: p for p in PAGES}


# ---------------------------------------------------------------- command building

def defaults(page: Page) -> Dict[str, Value]:
    return {f.dest: f.default for f in page.fields}


def build_argv(page: Page, values: Dict[str, Value]) -> List[str]:
    """Form values -> bustap arguments. Raises ValueError naming a missing required field."""
    argv: List[str] = list(page.prefix)
    positional: List[str] = []
    for f in page.fields:
        v = values.get(f.dest, f.default)
        if f.kind == BOOL:
            if v is True or v == "1":
                argv.append(f.flag or "")
            continue
        text = str(v).strip()
        if not text:
            if f.required:
                raise ValueError(f"'{f.label}' is required")
            continue
        if f.flag is None:
            positional.append(text)
        elif f.multi:
            for part in (x.strip() for x in text.split(MULTI_SEP)):
                if part:
                    argv += [f.flag, part]
        elif text != f.default or f.required:
            argv += [f.flag, text]
    return argv + positional


def changes_machine(argv: Sequence[str]) -> bool:
    """True for commands that modify the PC; the GUI asks before running those."""
    argv = list(argv)
    if argv[:2] == ["service", "start"]:
        return True
    if argv[:1] == ["connect"]:
        listing_only = (len(argv) > 1 and argv[1] == "com0com"
                        and "--pair" not in argv and "--remove" not in argv)
        return not listing_only
    return False


def command_line(argv: Sequence[str]) -> str:
    return "bustap " + subprocess.list2cmdline(list(argv))


# ---------------------------------------------------------------- child process

class Runner:
    """Runs `python -m bustap <argv>` and feeds its output to `events`.

    events gets ("out", line) for every output line and finally ("exit", returncode).
    """

    def __init__(self, argv: Sequence[str], cwd: Optional[str] = None):
        self.argv = list(argv)
        self.cwd = cwd
        self.events: "queue.Queue[Tuple[str, Union[str, int]]]" = queue.Queue()
        self.proc: Optional[subprocess.Popen] = None
        self._lock = threading.Lock()

    def start(self) -> None:
        from .cli import CONTROL_ENV
        env = dict(os.environ)
        src = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        env["PYTHONPATH"] = os.pathsep.join(x for x in (src, env.get("PYTHONPATH", "")) if x)
        env["PYTHONIOENCODING"] = "utf-8"
        env[CONTROL_ENV] = "1"
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        self.proc = subprocess.Popen(
            [_python_exe(), "-u", "-m", "bustap", *self.argv], cwd=self.cwd, env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            creationflags=flags)
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self) -> None:
        assert self.proc and self.proc.stdout
        for raw in self.proc.stdout:
            self.events.put(("out", raw.decode("utf-8", errors="replace").rstrip("\r\n")))
        self.events.put(("exit", self.proc.wait()))

    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def send(self, line: str) -> bool:
        """Write one line to the child's stdin (a marker label, or 'q')."""
        with self._lock:
            if not self.running() or not self.proc or not self.proc.stdin:
                return False
            try:
                self.proc.stdin.write((line.replace("\n", " ") + "\n").encode("utf-8"))
                self.proc.stdin.flush()
                return True
            except (OSError, ValueError):
                return False

    def stop(self, grace: float = 5.0) -> None:
        """Ask the command to stop cleanly; kill it if it has not exited after `grace` s."""
        self.send("q")
        proc = self.proc

        def reap() -> None:
            if proc is None:
                return
            try:
                proc.wait(grace)
            except subprocess.TimeoutExpired:
                proc.kill()
        threading.Thread(target=reap, daemon=True).start()

    def wait(self, timeout: Optional[float] = None) -> Optional[int]:
        if self.proc is None:
            return None
        try:
            return self.proc.wait(timeout)
        except subprocess.TimeoutExpired:
            return None


def _python_exe() -> str:
    """The console interpreter, also when the GUI itself runs under pythonw.exe."""
    exe = sys.executable
    if os.path.basename(exe).lower() == "pythonw.exe":
        console = os.path.join(os.path.dirname(exe), "python.exe")
        if os.path.exists(console):
            return console
    return exe


# ---------------------------------------------------------------- window

def main() -> int:
    try:
        app = App()
    except Exception as e:  # ImportError or TclError: no tkinter / no display
        print(f"error: cannot open the GUI ({e}). The command line still works: bustap --help",
              file=sys.stderr)
        return 1
    app.mainloop()
    return 0


def _app_class():
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    from . import __version__

    class _App(tk.Tk):
        POLL_MS = 50
        MAX_LOG_LINES = 5000

        def __init__(self) -> None:
            super().__init__()
            self.title(f"BusTap {__version__}")
            self.geometry("1040x700")
            self.minsize(820, 540)
            self.vars: Dict[str, Dict[str, tk.Variable]] = {}
            self.frames: Dict[str, ttk.Frame] = {}
            self.runner: Optional[Runner] = None
            self.page: Page = PAGES[0]
            self.preview = tk.StringVar()
            self.status = tk.StringVar(value="ready")
            self.marker = tk.StringVar()
            self._build()
            self.select(PAGES[0].key)
            self.protocol("WM_DELETE_WINDOW", self._on_close)
            self.after(self.POLL_MS, self._poll)

        # ------------------------------------------------------ layout
        def _build(self) -> None:
            self.columnconfigure(1, weight=1)
            self.rowconfigure(0, weight=1)

            nav = ttk.Frame(self, padding=(8, 8, 0, 8))
            nav.grid(row=0, column=0, sticky="ns")
            self.tree = ttk.Treeview(nav, show="tree", selectmode="browse", height=22)
            self.tree.column("#0", width=190)
            self.tree.pack(fill="y", expand=True)
            for p in PAGES:
                if not self.tree.exists("g:" + p.group):
                    self.tree.insert("", "end", "g:" + p.group, text=p.group, open=True)
                self.tree.insert("g:" + p.group, "end", p.key, text=p.title)
            self.tree.bind("<<TreeviewSelect>>", self._on_tree)

            right = ttk.Frame(self, padding=8)
            right.grid(row=0, column=1, sticky="nsew")
            right.columnconfigure(0, weight=1)
            right.rowconfigure(3, weight=1)

            self.holder = ttk.Frame(right)
            self.holder.grid(row=0, column=0, sticky="ew")
            self.holder.columnconfigure(0, weight=1)
            for p in PAGES:
                self.frames[p.key] = self._build_form(self.holder, p)

            cmd = ttk.Frame(right)
            cmd.grid(row=1, column=0, sticky="ew", pady=(8, 4))
            cmd.columnconfigure(0, weight=1)
            ttk.Entry(cmd, textvariable=self.preview, state="readonly",
                      font="TkFixedFont").grid(row=0, column=0, sticky="ew")
            self.run_btn = ttk.Button(cmd, text="Run", command=self.run)
            self.run_btn.grid(row=0, column=1, padx=(6, 0))
            self.stop_btn = ttk.Button(cmd, text="Stop", command=self.stop, state="disabled")
            self.stop_btn.grid(row=0, column=2, padx=(6, 0))

            mk = ttk.Frame(right)
            mk.grid(row=2, column=0, sticky="ew", pady=(0, 4))
            mk.columnconfigure(1, weight=1)
            ttk.Label(mk, text="Marker").grid(row=0, column=0, padx=(0, 6))
            self.marker_entry = ttk.Entry(mk, textvariable=self.marker, state="disabled")
            self.marker_entry.grid(row=0, column=1, sticky="ew")
            self.marker_entry.bind("<Return>", lambda _e: self.drop_marker())
            self.marker_btn = ttk.Button(mk, text="Drop marker", command=self.drop_marker,
                                         state="disabled")
            self.marker_btn.grid(row=0, column=2, padx=(6, 0))
            ttk.Button(mk, text="Clear log", command=self.clear_log).grid(row=0, column=3, padx=(6, 0))

            logf = ttk.Frame(right)
            logf.grid(row=3, column=0, sticky="nsew")
            logf.columnconfigure(0, weight=1)
            logf.rowconfigure(0, weight=1)
            self.log = tk.Text(logf, wrap="none", state="disabled", font="TkFixedFont", height=12)
            self.log.grid(row=0, column=0, sticky="nsew")
            sb = ttk.Scrollbar(logf, command=self.log.yview)
            sb.grid(row=0, column=1, sticky="ns")
            hb = ttk.Scrollbar(logf, orient="horizontal", command=self.log.xview)
            hb.grid(row=1, column=0, sticky="ew")
            self.log.configure(yscrollcommand=sb.set, xscrollcommand=hb.set)
            self.log.tag_configure("cmd", foreground="#1a5fb4")
            self.log.tag_configure("err", foreground="#c01c28")

            ttk.Label(self, textvariable=self.status, relief="sunken", anchor="w",
                      padding=(6, 2)).grid(row=1, column=0, columnspan=2, sticky="ew")

        def _build_form(self, parent: ttk.Frame, page: Page) -> ttk.Frame:
            frame = ttk.LabelFrame(parent, text=f"{page.group} · {page.title}", padding=8)
            frame.columnconfigure(1, weight=1)
            ttk.Label(frame, text=page.about, wraplength=640, justify="left").grid(
                row=0, column=0, columnspan=4, sticky="w", pady=(0, 6))
            self.vars[page.key] = {}
            for row, f in enumerate(page.fields, start=1):
                var: tk.Variable
                if f.kind == BOOL:
                    var = tk.BooleanVar(value=bool(f.default))
                    ttk.Checkbutton(frame, text=f.label, variable=var).grid(
                        row=row, column=1, sticky="w", pady=1)
                else:
                    var = tk.StringVar(value=str(f.default))
                    ttk.Label(frame, text=f.label + (" *" if f.required else "")).grid(
                        row=row, column=0, sticky="w", padx=(0, 8), pady=1)
                    if f.kind == CHOICE:
                        w = ttk.Combobox(frame, textvariable=var, values=f.choices,
                                         state="readonly", width=18)
                        w.grid(row=row, column=1, sticky="w", pady=1)
                    else:
                        ttk.Entry(frame, textvariable=var).grid(row=row, column=1, sticky="ew", pady=1)
                    if f.kind in (FILE, DIR, SAVE):
                        ttk.Button(frame, text="Browse…", width=9,
                                   command=lambda f=f, v=var: self._browse(f, v)).grid(
                            row=row, column=2, padx=(6, 0))
                hint = f.hint + (f"  (separate several with {MULTI_SEP})" if f.multi else "")
                if hint:
                    ttk.Label(frame, text=hint, foreground="#666666").grid(
                        row=row, column=3, sticky="w", padx=(8, 0))
                var.trace_add("write", lambda *_: self._refresh_preview())
                self.vars[page.key][f.dest] = var
            return frame

        def _browse(self, f: Field, var: "tk.Variable") -> None:
            if f.kind == DIR:
                path = filedialog.askdirectory(parent=self, title=f.label)
            elif f.kind == SAVE:
                path = filedialog.asksaveasfilename(parent=self, title=f.label)
            else:
                path = filedialog.askopenfilename(parent=self, title=f.label)
            if path:
                var.set(os.path.normpath(path))

        # ------------------------------------------------------ page state
        def _on_tree(self, _event=None) -> None:
            sel = self.tree.selection()
            if sel and sel[0] in PAGE_BY_KEY and sel[0] != self.page.key:
                self.select(sel[0])

        def select(self, key: str) -> None:
            self.page = PAGE_BY_KEY[key]
            for k, fr in self.frames.items():
                if k == key:
                    fr.grid(row=0, column=0, sticky="ew")
                else:
                    fr.grid_forget()
            if self.tree.selection() != (key,):
                self.tree.selection_set(key)
            self._refresh_preview()

        def values(self, key: Optional[str] = None) -> Dict[str, Value]:
            return {d: v.get() for d, v in self.vars[key or self.page.key].items()}

        def _refresh_preview(self) -> None:
            try:
                self.preview.set(command_line(build_argv(self.page, self.values())))
            except ValueError as e:
                self.preview.set(f"({e})")

        # ------------------------------------------------------ run / stop
        def run(self) -> None:
            if self.runner and self.runner.running():
                return
            try:
                argv = build_argv(self.page, self.values())
            except ValueError as e:
                messagebox.showwarning("BusTap", str(e), parent=self)
                return
            if changes_machine(argv) and not messagebox.askokcancel(
                    "BusTap", "This command changes this PC:\n\n" + command_line(argv)
                    + "\n\nRun it?", icon="warning", parent=self):
                return
            self._append("> " + command_line(argv), "cmd")
            self.runner = Runner(argv)
            try:
                self.runner.start()
            except OSError as e:
                self._append(f"cannot start: {e}", "err")
                self.runner = None
                return
            self._set_running(True, self.page.markers)

        def stop(self) -> None:
            if self.runner and self.runner.running():
                self.status.set("stopping…")
                self.runner.stop()

        def drop_marker(self) -> None:
            label = self.marker.get().strip()
            if label and self.runner and self.runner.send(label):
                self.marker.set("")

        def _set_running(self, running: bool, markers: bool = False) -> None:
            self.run_btn.configure(state="disabled" if running else "normal")
            self.stop_btn.configure(state="normal" if running else "disabled")
            state = "normal" if running and markers else "disabled"
            self.marker_entry.configure(state=state)
            self.marker_btn.configure(state=state)
            if running:
                self.status.set("running: " + self.preview.get())

        def _poll(self) -> None:
            r = self.runner
            if r is not None:
                lines: List[str] = []
                code: Optional[int] = None
                try:
                    while len(lines) < 500:
                        kind, payload = r.events.get_nowait()
                        if kind == "out":
                            lines.append(str(payload))
                        else:
                            code = int(payload)
                            break
                except queue.Empty:
                    pass
                if lines:
                    self._append("\n".join(lines))
                if code is not None:
                    self._append(f"[exit {code}]", "err" if code else "cmd")
                    self.status.set(f"finished, exit code {code}")
                    self.runner = None
                    self._set_running(False)
            self.after(self.POLL_MS, self._poll)

        # ------------------------------------------------------ log
        def _append(self, text: str, tag: str = "") -> None:
            self.log.configure(state="normal")
            self.log.insert("end", text + "\n", tag)
            extra = int(self.log.index("end-1c").split(".")[0]) - self.MAX_LOG_LINES
            if extra > 0:
                self.log.delete("1.0", f"{extra + 1}.0")
            self.log.configure(state="disabled")
            self.log.see("end")

        def clear_log(self) -> None:
            self.log.configure(state="normal")
            self.log.delete("1.0", "end")
            self.log.configure(state="disabled")

        def log_text(self) -> str:
            return self.log.get("1.0", "end-1c")

        def _on_close(self) -> None:
            if self.runner and self.runner.running():
                if not messagebox.askokcancel(
                        "BusTap", "A command is still running. Stop it and quit?", parent=self):
                    return
                self.runner.stop(grace=3.0)
                self.runner.wait(4.0)
            self.destroy()

    return _App


def App():
    """Create the main window (imports tkinter lazily so the CLI never needs it)."""
    return _app_class()()


if __name__ == "__main__":
    sys.exit(main())
