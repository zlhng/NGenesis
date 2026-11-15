# CLAUDE.md – NGenesis / BusTap

Guidance for Claude Code working in this repo.

## What this is
BusTap: an offline Python CLI (`python -m bustap`) that orchestrates Wireshark tools, Npcap, USBPcap,
com0com/hub4com and VirtualBox to connect, capture, partition, replay, export and simulate
Ethernet / USB / RS232 traffic on Windows machine PCs (Win10/11, Win10 IoT LTSC).
Spec: https://claude.ai/artifact/9kVL3yhbnDUmMSaTJGVaqV · Whiteboard: https://claude.ai/artifact/MB7r8bbQBi3s3sAjtWk658

## Hard rules
- **Offline first.** Runtime deps: Python stdlib + `pyserial` only. Do not add packages without asking;
  anything new must be installable from a wheel in `offline/`.
- **No packet capture code of our own** for Ethernet/USB: shell out to `dumpcap`/`tshark` via `bustap/tools.py`.
  Serial is the exception (`serialio.py`).
- External binaries are found only through `tools.find()/tools.need()` (PATH, default install dirs,
  or `BUSTAP_<NAME>` env override). Never hard-code paths elsewhere.
- Output is always pcapng readable by Wireshark. Serial = LINKTYPE_USER0, direction in `epb_flags`
  (2 = TX app->device, 1 = RX device->app). Keep that contract: replay/simulate/learn depend on it.
- Never break the session folder layout (`session.json`, `markers.jsonl`, `*.pcapng`, `slices/`, `split/`, `exports/`).
- Commands that change the machine (`connect …`, `service start`) must stay explicit opt-in; never call them implicitly.

## Layout
| File | Role |
| --- | --- |
| `bustap/cli.py` | argparse commands, thin; logic lives in modules below |
| `bustap/pcapng.py` | writer, rotating writer, reader (pcapng + pcap), window copy, time split |
| `bustap/serialio.py` | gap framer, SerialBridge (MITM), MonitorReader (hub4com) |
| `bustap/session.py` | capture session lifecycle, markers, slice, split |
| `bustap/netparse.py` | Ethernet/NULL/raw IP -> TCP/UDP payloads, conversation() |
| `bustap/replay.py` | timed replay + reply comparison (serial, TCP) |
| `bustap/export.py` | CSV/JSON/hex, tshark decode, mergecap |
| `bustap/simulate.py` | rules, learn-from-capture, Python handler, serial/TCP transports |
| `bustap/connect.py` | setupc, VBoxManage, netsh wrappers |
| `bustap/tools.py` | binary discovery, services, admin check |
| `bustap/gui.py` | tkinter front end: `PAGES` form specs -> `build_argv()` -> `Runner` child `python -m bustap ...`; no logic of its own. A new CLI option needs a matching `Field` (a test checks every page parses) |

## Dev workflow
- Run: `run.bat <command>` (Windows) or `PYTHONPATH=. python -m bustap <command>`. GUI: `gui.bat` or `bustap gui`.
- The GUI drives the CLI through stdin when `BUSTAP_CONTROL_STDIN=1`: `q`/EOF stops, other lines are capture markers.
- Test: `python -m unittest discover -s tests -v` — must pass before every commit. Tests use pyserial
  `socket://` URLs and local TCP instead of hardware; add a test the same way for every new feature.
- Style: Python 3.10+, type hints, small functions, no global state except in handlers.
- Commit messages: imperative, one topic per commit.

## Known gaps / next work
USB replay (not planned), device pickers in the GUI (interfaces/COM ports from `list`), run capture as a Windows service, Modbus-aware simulator,
Wireshark extcap for live serial view.
