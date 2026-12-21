# CLAUDE.md – NGenesis / BusTap

Guidance for Claude Code working in this repo.

## What this is
BusTap: an offline Python CLI (`python -m bustap`) that orchestrates Wireshark tools, Npcap, USBPcap,
com0com/hub4com and VirtualBox to connect, capture, partition, replay, export and simulate
Ethernet / USB / RS232 traffic on Windows machine PCs (Win10/11, Win10 IoT LTSC).
Spec: https://claude.ai/artifact/9kVL3yhbnDUmMSaTJGVaqV · Whiteboard: https://claude.ai/artifact/MB7r8bbQBi3s3sAjtWk658

## Hard rules
- **Offline first.** Runtime deps: Python stdlib (incl. tkinter) + `pyserial` only. Do not add packages without asking;
  anything new must be installable from a wheel in `offline/`.
- **No packet capture code of our own** for Ethernet/USB: shell out to `dumpcap`/`tshark` via `bustap/tools.py`.
  Serial is the exception (`serialio.py`).
- External binaries are found only through `tools.find()/tools.need()` (PATH, default install dirs,
  or `BUSTAP_<NAME>` env override). Never hard-code paths elsewhere.
- Start helper programs only through `tools.run()/run_hidden()/popen()` (no console window; the GUI runs
  under pythonw and would flash one per program). A test fails on any direct `subprocess` call.
- Output is always pcapng readable by Wireshark. Serial = LINKTYPE_USER0, direction in `epb_flags`
  (2 = TX app->device, 1 = RX device->app). Keep that contract: replay/simulate/learn depend on it.
  Windows events = LINKTYPE_USER1 (one text line per event, comment = summary), never USER0.
- Never break the session folder layout (`session.json`, `markers.jsonl`, `*.pcapng`, `events.jsonl`, `slices/`, `split/`, `exports/`).
- Commands that change the machine (`connect …`, `service start`) must stay explicit opt-in; never call them implicitly.

## Layout
| File | Role |
| --- | --- |
| `bustap/cli.py` | argparse commands, thin; logic lives in modules below |
| `bustap/gui.py` | tkinter GUI over the same modules; worker threads talk to Tk only via `App.ui()` / log queue |
| `bustap/pcapng.py` | writer, rotating writer, reader (pcapng + pcap), window copy, time split |
| `bustap/serialio.py` | gap framer, SerialBridge (MITM), MonitorReader (hub4com, direct `--com` listen/tap) |
| `bustap/session.py` | capture session lifecycle, markers, slice, split |
| `bustap/netparse.py` | Ethernet/NULL/raw IP -> TCP/UDP payloads, conversation() |
| `bustap/replay.py` | timed replay + reply comparison (serial, TCP) |
| `bustap/export.py` | CSV/JSON/hex, tshark decode, mergecap |
| `bustap/simulate.py` | rules, learn-from-capture/session, Python handler, serial/TCP transports, `Fleet` (many ports) |
| `bustap/winevent.py` | Windows event logs via `wevtutil` (read-only): parse, `EventWatcher` polls new records |
| `bustap/connect.py` | setupc, VBoxManage, netsh wrappers |
| `bustap/tools.py` | binary discovery (incl. portable `wireshark\`), interface listing/`all`, services, admin check |
| `tools/build_portable.py` | builds `dist\BusTap-portable` (own Python+tkinter, pyserial, Wireshark copy, `offline\` installers), its zip, and `BusTap-setup.exe` (IExpress) |
| `tools/setup/` | `install.ps1` / `uninstall.ps1` run by BusTap-setup.exe: per-user, no admin, data in `Documents\BusTap`. Keep them ASCII (PS 5.1) |

## Dev workflow
- Run: `run.bat <command>` (Windows) or `PYTHONPATH=. python -m bustap <command>`. GUI: `gui.bat` or `bustap gui`.
  Both .bat files find Python through `tools\findpy.bat`: `.venv` only while the Python it was made from exists
  for the current user, else `py -3`, `%LOCALAPPDATA%\Programs\Python\Python3*`, then PATH. Never hard-code a
  user's Python path; call Windows tools in .bat files by `%SystemRoot%\System32\…` (PATH may lack System32).
- Test: `python -m unittest discover -s tests -v` — must pass before every commit (GUI test needs a display:
  `xvfb-run` on Linux, skipped otherwise; the portable build test runs only with `BUSTAP_TEST_PORTABLE=1`). Never touch Tk widgets from a worker thread; use `App.ui()`. Tests use pyserial
  `socket://` URLs and local TCP instead of hardware; add a test the same way for every new feature.
- Style: Python 3.10+, type hints, small functions, no global state except in handlers.
- Commit messages: imperative, one topic per commit.

## Known gaps / next work
USB replay (not planned), run capture as a Windows service, Modbus-aware simulator,
Wireshark extcap for live serial view.
