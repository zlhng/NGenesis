# NGenesis · BusTap

One offline CLI to **connect, capture, partition, replay, export and simulate** traffic between a machine PC and its devices over **Ethernet, USB and RS232**. BusTap drives free tools (Wireshark's `dumpcap`/`tshark`/`mergecap`, Npcap, USBPcap, com0com, hub4com, VirtualBox) and keeps every result as pcapng that Wireshark opens directly.

- Spec: [BusTap tool spec](https://claude.ai/artifact/9kVL3yhbnDUmMSaTJGVaqV)
- Architecture and MVP plan: [whiteboard](https://claude.ai/artifact/MB7r8bbQBi3s3sAjtWk658)

## Install (Windows, offline-capable)

1. Install **Wireshark** and tick **Npcap** (with *Support loopback traffic*) and **USBPcap**. Reboot.
2. Optional: **com0com** 3.0.0.0 signed (serial tap/simulation), **hub4com** 2.1 (unzip to `tools\hub4com`), **VirtualBox**.
3. Python 3.10+, then either `pip install .` (gives `bustap`) or run from source with `run.bat`.
4. `bustap doctor` – every required line must say OK.

No internet on the target? Run `tools\fetch_offline.bat` on a connected PC and copy `offline\` across.

## Portable package (no Python on the target)

```bat
.venv\Scripts\python tools\build_portable.py        :: -> dist\BusTap-portable\, .zip and BusTap-setup.exe
```

**`BusTap-setup.exe`** is the one file to hand out. Double-click it on the target PC: it asks for a folder
(default `%LOCALAPPDATA%\Programs\BusTap`, no administrator rights), unpacks there and adds Start menu
shortcuts (BusTap, BusTap (administrator) for USB capture, BusTap command prompt, Uninstall BusTap) plus an
*Apps & features* entry. Captures are saved in `Documents\BusTap\sessions`; upgrading (run a newer setup) and
uninstalling never touch them. `BusTap-setup.exe /Q` installs quietly with the defaults. The zip works too:
unzip anywhere and use `gui.bat` / `run.bat`.

The folder carries its own Python (with tkinter), pyserial, BusTap, a copy of the installed Wireshark
(dumpcap/tshark/mergecap/extcap; `--wireshark DIR` or `--no-wireshark`), `tools\hub4com` if present, and every
installer found in `offline\` under `prereqs\`. Unzip anywhere and use `gui.bat` / `run.bat`. Drivers can't be
portable: install Npcap (Ethernet), USBPcap (USB) and com0com (bridge mode) once per PC with the GUI's
Setup tab → **Install prerequisites…**, `run.bat install-prereqs` (`--list` to only look), or
`install_prereqs.bat` as administrator. Each installs only what is missing; each driver asks for UAC.
Direct COM capture needs no driver.

## GUI

Double-click **`gui.bat`** (or `bustap gui`). Run as administrator for the Connect tab and USB capture.

| Tab | What you do there |
| --- | --- |
| Setup | See which tools/services are missing, start Npcap/USBPcap, list interfaces, COM ports, VMs |
| Capture | Pick Ethernet, USB **and COM ports** in one list (All Ethernet / All USB / All COM, one COM baud), add Y-cable taps or com0com bridges, Windows events, rotation or one file, Start/Stop, drop markers while it runs |
| Sessions | Browse recordings, double-click a file to open it in Wireshark, split, slice between markers, export |
| Replay | Send recorded serial frames or TCP payloads and see match/diff per step |
| Simulate | Learn a device from a capture (or rules / Python handler) and answer on COM, TCP or a VM UART |
| Connect | Create com0com pairs, set a VirtualBox UART mode, add an IP alias |

The GUI uses tkinter (part of the standard Python installer on Windows) and the same modules as the CLI.
dumpcap, tshark, USBPcapCMD, wevtutil and the other helper programs run hidden: no console windows pop up
while listing or capturing (only Wireshark itself opens a window, when you double-click a file).

**Size limit** (Capture tab, 10 GB): BusTap warns in the log at 80 %, then stops and saves at the limit. Untick
*Stop capture at the limit* to only be warned. Putting everything in one file needs as much free disk again
while it merges; if there isn't enough, the separate files are kept.

## Command line (quick tour)

```bat
bustap doctor
bustap list                                   :: interfaces, COM ports, com0com pairs, VMs

:: wiring
bustap connect com0com --pair COM10,COM11     :: app opens COM10, BusTap uses COM11
bustap connect vm --vm Win7Legacy --mode tcpserver --port 5555
bustap connect ip --nic "Ethernet 2" --ip 192.168.0.11/24

:: capture: Ethernet + USB + serial tap in one session (type a label + Enter = marker)
bustap capture --name buyoff --eth "Ethernet 2" --usb \\.\USBPcap1 ^
               --serial COM11:COM1@115200 --rotate-sec 300

:: capture straight from this PC's own ports (no com0com)
bustap capture --eth all --usb all --com COM3@115200       :: every NIC, every USB root hub, listen on COM3
bustap capture --eth all --usb all --com all@115200        :: ...and listen on every COM port
bustap capture --com COM3+COM4@9600                        :: Y-cable tap: COM3 hears TX, COM4 hears RX
bustap capture --eth all --max-gb 10                        :: stop at 10 GB (without --max-gb: only a warning; 0 = off)

:: partition
bustap mark sessions\buyoff_20261113-150000 "homing done"
bustap slice sessions\buyoff_20261113-150000 --from "homing done" --to +600
bustap split sessions\buyoff_20261113-150000 --every-sec 60

:: export (CSV/JSON/hex; --decode uses tshark; --merge builds one timeline)
bustap export sessions\buyoff_20261113-150000 --format csv,hex --merge

:: replay
bustap replay serial sessions\...\serial_COM1_00001.pcapng --port COM1 --baud 115200
bustap replay tcp sessions\...\eth_Ethernet_2_00001.pcapng --server-port 502 --to 192.168.0.11:502

:: simulate the device
bustap simulate --learn sessions\...\serial_COM1_00001.pcapng --serial COM11 --baud 115200
bustap simulate --rules examples\rules.example.json --listen 192.168.0.11:502
bustap simulate --handler examples\handler_example.py --connect 127.0.0.1:5555   :: VirtualBox UART

:: simulate many ports at once
bustap simulate --rules examples\rules.example.json --serial all --baud 9600   :: every COM port on the PC
bustap simulate --rules r.json --serial COM11,COM12@19200 --listen 0.0.0.0:502
bustap simulate --session sessions\buyoff_20261113-150000 --map COM1=COM11   :: every recorded serial device
```

## How serial is captured

```
App ── COM10 ⇄ com0com ⇄ COM11 ── BusTap bridge ── COM1 ── device
                                     └─ serial_COM1_*.pcapng (TX/RX frames)
```

Three ways to get serial traffic:

| Option | Wiring | Notes |
| --- | --- | --- |
| `--com PORT@baud` | BusTap opens the PC's COM port and listens | nothing else may open that port; frames are RX |
| `--com TX+RX@baud` | Y-cable / RS232 tap into two COM ports | passive, both directions, no driver |
| `--serial APP:DEV@baud` | com0com bridge (below) | app keeps running on the PC, BusTap forwards |

`--serial APP_PORT:DEVICE_PORT@baud`: APP_PORT is the com0com end the app does **not** open. A frame ends after `--gap-ms` of silence (default 3.5 character times). Frames are link type USER0 (147) with direction in `epb_flags`; in Wireshark filter `frame.packet_flags_direction == 2` for TX, and map USER0 to a dissector (e.g. `mbrtu`) under *Preferences → Protocols → DLT_USER*.

Need RTS/CTS/DTR passed through? Use `--serial-backend hub4com --hub-mon CNCB1=COM21,CNCB2=COM22`.

## Windows events next to the traffic

```bat
run.bat capture --eth all --com COM3@115200 --events System,Application,pnp --one-file
```

`--events` (GUI: Capture tab → **Windows events**) reads event logs with Windows' own `wevtutil`, read-only,
about once a second, and records every event that happens during the capture at its own Windows timestamp:
so a USB unplug, a driver error or a NIC link drop sits at the exact point in the traffic where it happened.

| Log | Shows |
| --- | --- |
| `System` | driver errors, NIC link up/down, service starts and stops |
| `Application` | application crashes and errors |
| `pnp` (Kernel-PnP/Configuration) | devices added / removed (USB, COM adapters) |
| `usb` (DriverFrameworks-UserMode/Operational) | USB device connects; **off in Windows by default**, BusTap tells you how to turn it on |
| `Security` | needs administrator |
| any other log name | e.g. `"Windows PowerShell"` |
| `default` | System + Application |

Each event is one packet on link type USER1 (148), one interface per log (`winevent:System`), holding a text line
(`time LEVEL [log] source id: message`) plus a packet comment (`ERROR Service Control Manager 7000`) that Wireshark
can show as a column (right-click *Packet comments* → Apply as Column). `events.jsonl` holds every field for
scripts, and CSV/JSON export shows events as text. Replay, simulate and learn ignore events (they read USER0 only).

## Session folder

```
sessions/<name>_<YYYYmmdd-HHMMSS>/
  session.json  markers.jsonl
  eth_*.pcapng  usb_*.pcapng  serial_*.pcapng  events_*.pcapng  events.jsonl
  capture_all.pcapng            (instead of the parts, with --one-file)
  slices/  split/  exports/
```

## Tests

```
python -m unittest discover -s tests -v
```
No hardware needed: pyserial `socket://` ports and local TCP stand in for COM ports and devices.

## Limits

USB is capture/export only (simulate USB devices at the DLL/API layer). TCP replay resends payloads on a new connection, not raw frames. The serial bridge adds roughly 1–5 ms latency.
