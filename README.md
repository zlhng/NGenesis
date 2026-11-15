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

## Quick tour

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
```

## GUI

```bat
bustap gui            :: or bustap-gui after pip install, or gui.bat from source
```

A tkinter window (standard library, nothing extra to install) with one form per command. Each form
shows the exact `bustap ...` command line it will run, streams the output into a log, and has
**Stop** (clean stop, files are finalized) and, while capturing, a **Marker** box. Commands that
change the PC (`connect ...`, `service start`) ask for confirmation first.

## How serial is captured

```
App ── COM10 ⇄ com0com ⇄ COM11 ── BusTap bridge ── COM1 ── device
                                     └─ serial_COM1_*.pcapng (TX/RX frames)
```

`--serial APP_PORT:DEVICE_PORT@baud`: APP_PORT is the com0com end the app does **not** open. A frame ends after `--gap-ms` of silence (default 3.5 character times). Frames are link type USER0 (147) with direction in `epb_flags`; in Wireshark filter `frame.packet_flags_direction == 2` for TX, and map USER0 to a dissector (e.g. `mbrtu`) under *Preferences → Protocols → DLT_USER*.

Need RTS/CTS/DTR passed through? Use `--serial-backend hub4com --hub-mon CNCB1=COM21,CNCB2=COM22`.

## Session folder

```
sessions/<name>_<YYYYmmdd-HHMMSS>/
  session.json  markers.jsonl
  eth_*.pcapng  usb_*.pcapng  serial_*.pcapng
  slices/  split/  exports/
```

## Tests

```
python -m unittest discover -s tests -v
```
No hardware needed: pyserial `socket://` ports and local TCP stand in for COM ports and devices.

## Limits

USB is capture/export only (simulate USB devices at the DLL/API layer). TCP replay resends payloads on a new connection, not raw frames. The serial bridge adds roughly 1–5 ms latency.
