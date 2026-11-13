@echo off
rem Run on a PC WITH internet. Fills ..\offline\ with everything a machine PC needs.
rem Needs winget 1.8+ and Python. com0com and hub4com must be added by hand (not on winget).
setlocal
set "OUT=%~dp0..\offline"
if not exist "%OUT%" mkdir "%OUT%"

winget download -e --id WiresharkFoundation.Wireshark -d "%OUT%" --accept-package-agreements --accept-source-agreements
winget download -e --id Nmap.Npcap -d "%OUT%" --accept-package-agreements
winget download -e --id desowin.USBPcap -d "%OUT%" --accept-package-agreements

python -m pip download -d "%OUT%" pyserial
python -m pip wheel -w "%OUT%" --no-deps "%~dp0.."

echo.
echo Add by hand to %OUT%:
echo   - com0com 3.0.0.0 signed (setup_com0com_W7_x64_signed.exe)
echo   - hub4com 2.1 (unzip into tools\hub4com on the target)
echo On the target: install Wireshark (tick Npcap with loopback + USBPcap), then
echo   python -m pip install --no-index --find-links offline bustap
pause
