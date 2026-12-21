"""Build a portable BusTap folder (and zip) that runs on a machine PC with nothing installed.

    python tools\\build_portable.py [--out dist] [--wireshark DIR | --no-wireshark] [--no-zip | --no-setup]
    python tools\\build_portable.py --setup-only      re-make BusTap-setup.exe from the existing zip

Writes dist\\BusTap-portable\\ (folder), BusTap-portable.zip, and BusTap-setup.exe: one file that
installs for the current user (no admin), with Start menu shortcuts and an uninstaller
(tools\\setup\\*.ps1, packed by Windows' own IExpress).

The package holds:
  python\\      a trimmed copy of the Python running this script (stdlib + tkinter + pyserial)
  bustap\\      the tool itself (found through python\\Lib\\site-packages\\bustap_portable.pth)
  wireshark\\   optional copy of an installed Wireshark (dumpcap/tshark/mergecap/extcap)
  tools\\hub4com\\  if present in this repo
  prereqs\\     every installer in offline\\ (Npcap, USBPcap, Wireshark, com0com) for drivers
  run.bat, gui.bat, install_prereqs.bat, PORTABLE.txt

Drivers (Npcap for Ethernet, USBPcap for USB, com0com for virtual pairs) cannot be portable:
run install_prereqs.bat once as administrator. Direct COM capture needs no driver at all.
"""
from __future__ import annotations

import argparse
import fnmatch
import glob
import os
import shutil
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAME = "BusTap-portable"

# stdlib parts a capture tool never needs (saves ~40 MB)
LIB_SKIP = {"site-packages", "test", "idlelib", "ensurepip", "lib2to3", "turtledemo",
            "pydoc_data", "venv", "unittest", "tkinter/test"}
COPY_SKIP = ("__pycache__", "*.pyc", "*.pyo")

RUN_BAT = r"""@echo off
rem BusTap portable: run.bat doctor | run.bat capture --eth all --com COM3@115200 ...
setlocal
set "PYTHONHOME="
set "PYTHONPATH="
"%~dp0python\python.exe" -s -m bustap %*
"""

GUI_BAT = r"""@echo off
rem BusTap portable GUI. Right-click > Run as administrator for USB capture and the Connect tab.
setlocal
set "PYTHONHOME="
set "PYTHONPATH="
cd /d "%~dp0"
start "" "%~dp0python\pythonw.exe" -s -m bustap gui
"""

INSTALL_BAT = r"""@echo off
rem Installs the capture drivers from prereqs\ (run once, as administrator).
rem Npcap = Ethernet capture, USBPcap = USB capture, com0com = virtual COM pairs (bridge mode).
rem Wireshark is only installed when this package has no wireshark\ folder.
setlocal enabledelayedexpansion
net session >nul 2>&1 || (echo Please right-click install_prereqs.bat and choose "Run as administrator". & pause & exit /b 1)
cd /d "%~dp0prereqs"
for %%P in (npcap*.exe Npcap*.exe) do (echo Installing %%P - tick "Support loopback traffic" & start /wait "" "%%P")
for %%P in (USBPcap*.exe) do (echo Installing %%P & start /wait "" "%%P")
if not exist "%~dp0wireshark\dumpcap.exe" (
  for %%P in (Wireshark*.exe Wireshark*.msi) do (echo Installing %%P & start /wait "" "%%P")
)
for %%P in (setup_com0com*.exe com0com*.exe) do (echo Installing %%P & start /wait "" "%%P")
echo.
echo Done. Reboot if USBPcap was installed, then run: run.bat doctor
pause
"""

README = """BusTap portable
================

No Python or pip needed: everything runs from this folder (copy it anywhere, e.g. a USB stick).

  gui.bat                 desktop GUI
  run.bat <command>       command line, e.g.  run.bat doctor   run.bat list
  install_prereqs.bat     once per PC, as administrator: Npcap / USBPcap / com0com drivers
                          (or GUI Setup tab -> "Install prerequisites...", or run.bat install-prereqs)

Capture straight from this PC's ports:
  run.bat capture --eth all                      every Ethernet NIC (needs Npcap)
  run.bat capture --usb all                      every USB root hub (needs USBPcap, admin)
  run.bat capture --com COM3@115200              listen on COM3 (no driver needed)
  run.bat capture --com COM3+COM4@9600           Y-cable tap: COM3 hears TX, COM4 hears RX
  run.bat capture --eth all --usb all --com COM3@115200 --one-file   all in ONE pcapng

Sessions are written to .\\sessions\\ (GUI) or the folder you run from (command line).
Contents: {contents}
"""


def _ignore(base: str | None = None):
    """copytree filter: drop caches everywhere and, under `base`, the LIB_SKIP paths."""
    def ign(d, names):
        rel = os.path.relpath(d, base).replace("\\", "/") if base else None
        out = set()
        for n in names:
            path = n if rel in (None, ".") else f"{rel}/{n}"
            if any(fnmatch.fnmatch(n, p) for p in COPY_SKIP) or (base and path in LIB_SKIP):
                out.add(n)
        return out
    return ign


def copy_python(src: str, dst: str) -> None:
    """Copy a CPython install (not a venv) with stdlib, DLLs and Tcl/Tk."""
    if not os.path.isfile(os.path.join(src, "python.exe")):
        raise SystemExit(f"error: {src} is not a Windows Python install (no python.exe)")
    os.makedirs(dst)
    for f in os.listdir(src):
        p = os.path.join(src, f)
        if os.path.isfile(p) and (f.lower().endswith((".exe", ".dll")) or f == "LICENSE.txt"):
            shutil.copy2(p, dst)
    shutil.copytree(os.path.join(src, "DLLs"), os.path.join(dst, "DLLs"), ignore=_ignore())
    lib = os.path.join(src, "Lib")
    shutil.copytree(lib, os.path.join(dst, "Lib"), ignore=_ignore(lib))
    if os.path.isdir(os.path.join(src, "tcl")):
        shutil.copytree(os.path.join(src, "tcl"), os.path.join(dst, "tcl"), ignore=_ignore())
    site = os.path.join(dst, "Lib", "site-packages")
    os.makedirs(site, exist_ok=True)
    # python\Lib\site-packages -> package root, so 'import bustap' works from any folder
    with open(os.path.join(site, "bustap_portable.pth"), "w") as f:
        f.write("..\\..\\..\n")


def copy_pyserial(site: str) -> str:
    wheels = sorted(glob.glob(os.path.join(ROOT, "offline", "pyserial-*.whl")))
    if wheels:
        with zipfile.ZipFile(wheels[-1]) as z:
            z.extractall(site)
        return os.path.basename(wheels[-1])
    try:
        import serial
    except ImportError:
        raise SystemExit("error: pyserial not found: pip install pyserial, or put its wheel in offline\\")
    shutil.copytree(os.path.dirname(serial.__file__), os.path.join(site, "serial"), ignore=_ignore())
    return f"pyserial {serial.__version__} (installed copy)"


def find_wireshark(given: str | None) -> str | None:
    if given:
        if not os.path.isfile(os.path.join(given, "dumpcap.exe")):
            raise SystemExit(f"error: no dumpcap.exe in {given}")
        return given
    pf = os.environ.get("ProgramFiles", r"C:\Program Files")
    d = os.path.join(pf, "Wireshark")
    return d if os.path.isfile(os.path.join(d, "dumpcap.exe")) else None


VC_DLLS = ("vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll", "msvcp140_1.dll", "msvcp140_2.dll",
           "msvcp140_atomic_wait.dll", "msvcp140_codecvt_ids.dll", "concrt140.dll")


def copy_vc_runtime(dest: str) -> list:
    """Wireshark's exes need the VC++ runtime, which its installer puts in System32, not in its folder.
    Copy it app-local so dumpcap/tshark start on a PC without vc_redist (e.g. a clean IoT LTSC)."""
    sysdir = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    copied = []
    for name in VC_DLLS:
        src = os.path.join(sysdir, name)
        if os.path.isfile(src) and not os.path.isfile(os.path.join(dest, name)):
            shutil.copy2(src, dest)
            copied.append(name)
    return copied


def build(out: str, wireshark: str | None, python_dir: str, make_zip: bool) -> str:
    pkg = os.path.join(os.path.abspath(out), NAME)
    if os.path.exists(pkg):
        shutil.rmtree(pkg)
    contents = []
    print(f"python   <- {python_dir}")
    copy_python(python_dir, os.path.join(pkg, "python"))
    contents.append(f"Python {sys.version.split()[0]} with tkinter")
    contents.append(copy_pyserial(os.path.join(pkg, "python", "Lib", "site-packages")))
    shutil.copytree(os.path.join(ROOT, "bustap"), os.path.join(pkg, "bustap"), ignore=_ignore())
    shutil.copytree(os.path.join(ROOT, "examples"), os.path.join(pkg, "examples"), ignore=_ignore())
    shutil.copy2(os.path.join(ROOT, "README.md"), pkg)
    if wireshark:
        print(f"wireshark <- {wireshark}")
        shutil.copytree(wireshark, os.path.join(pkg, "wireshark"), ignore=_ignore())
        contents.append("Wireshark (dumpcap, tshark, mergecap, extcap)")
        # USBPcap only drops its extcap into Wireshark when Wireshark was installed first
        ext = os.path.join(pkg, "wireshark", "extcap", "USBPcapCMD.exe")
        usbcmd = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "USBPcap", "USBPcapCMD.exe")
        if not os.path.isfile(ext) and os.path.isfile(usbcmd):
            os.makedirs(os.path.dirname(ext), exist_ok=True)
            shutil.copy2(usbcmd, ext)
            contents.append("USBPcapCMD extcap")
        vc = copy_vc_runtime(os.path.join(pkg, "wireshark"))
        if vc:
            contents.append("Visual C++ runtime")
        else:
            print("note: Visual C++ runtime DLLs not found; dumpcap needs vc_redist.x64 on the target PC")
    hub =os.path.join(ROOT, "tools", "hub4com")
    if os.path.isdir(hub):
        shutil.copytree(hub, os.path.join(pkg, "tools", "hub4com"))
        contents.append("hub4com")
    pre = os.path.join(pkg, "prereqs")
    os.makedirs(pre)
    for f in sorted(glob.glob(os.path.join(ROOT, "offline", "*"))):
        if f.lower().endswith((".exe", ".msi", ".zip")):
            shutil.copy2(f, pre)
            contents.append(os.path.basename(f))
    for name, text in (("run.bat", RUN_BAT), ("gui.bat", GUI_BAT),
                       ("install_prereqs.bat", INSTALL_BAT),
                       ("PORTABLE.txt", README.format(contents=", ".join(contents)))):
        with open(os.path.join(pkg, name), "w", newline="\r\n") as fh:
            fh.write(text)
    if not wireshark:
        print("note: no Wireshark bundled; put its installer in offline\\ or pass --wireshark DIR")
    if not any(f.lower().startswith("npcap") for f in os.listdir(pre)):
        print("note: no Npcap installer in offline\\ (run tools\\fetch_offline.bat on a connected PC)")
    if make_zip:
        z = shutil.make_archive(pkg, "zip", os.path.dirname(pkg), NAME)
        print(f"zip      -> {z}")
    print(f"package  -> {pkg}")
    return pkg


SETUP_FILES = ("install.bat", "install.ps1", "uninstall.ps1")
SED = """[Version]
Class=IEXPRESS
SEDVersion=3
[Options]
PackagePurpose=InstallApp
ShowInstallProgramWindow=1
HideExtractAnimation=0
UseLongFileName=1
InsideCompressed=0
CAB_FixedSize=0
CAB_ResvCodeSigning=0
RebootMode=N
InstallPrompt=%InstallPrompt%
DisplayLicense=%DisplayLicense%
FinishMessage=%FinishMessage%
TargetName=%TargetName%
FriendlyName=%FriendlyName%
AppLaunched=%AppLaunched%
PostInstallCmd=%PostInstallCmd%
AdminQuietInstCmd=%AdminQuietInstCmd%
UserQuietInstCmd=%UserQuietInstCmd%
SourceFiles=SourceFiles
[Strings]
InstallPrompt=
DisplayLicense=
FinishMessage=
TargetName={target}
FriendlyName=BusTap setup
AppLaunched=cmd /c install.bat
PostInstallCmd=<None>
AdminQuietInstCmd=cmd /c install.bat -Quiet
UserQuietInstCmd=cmd /c install.bat -Quiet
{file_strings}
[SourceFiles]
SourceFiles0={stage}\\
[SourceFiles0]
{file_list}
"""


def make_setup(zip_path: str, out_dir: str) -> str:
    """One BusTap-setup.exe (IExpress, built into Windows): the zip + tools\\setup\\ scripts.
    IExpress keeps no subfolders, so the zip travels whole and install.ps1 unpacks it."""
    import subprocess
    iexpress = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "iexpress.exe")
    if not os.path.isfile(iexpress):
        raise SystemExit("error: iexpress.exe not found (it ships with Windows)")
    stage = os.path.join(out_dir, "setup-stage")
    if os.path.exists(stage):
        shutil.rmtree(stage)
    os.makedirs(stage)
    names = [os.path.basename(zip_path)] + list(SETUP_FILES)
    shutil.copy2(zip_path, stage)
    for f in SETUP_FILES:
        shutil.copy2(os.path.join(ROOT, "tools", "setup", f), stage)
    exe = os.path.join(out_dir, "BusTap-setup.exe")
    if os.path.exists(exe):
        os.remove(exe)
    sed = os.path.join(stage, "bustap.sed")
    with open(sed, "w", newline="\r\n") as fh:
        fh.write(SED.format(target=exe, stage=stage,
                            file_strings="\n".join(f'FILE{i}="{n}"' for i, n in enumerate(names)),
                            file_list="\n".join(f"%FILE{i}%=" for i in range(len(names)))))
    subprocess.run([iexpress, "/N", "/Q", sed], check=False)
    if not os.path.isfile(exe):
        raise SystemExit(f"error: IExpress did not write {exe}")
    shutil.rmtree(stage, ignore_errors=True)
    print(f"setup    -> {exe}")
    return exe


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=os.path.join(ROOT, "dist"))
    ap.add_argument("--wireshark", help="Wireshark folder to bundle (default: Program Files\\Wireshark if installed)")
    ap.add_argument("--no-wireshark", action="store_true")
    ap.add_argument("--python", default=sys.base_prefix, help="Python install to copy (default: this one)")
    ap.add_argument("--no-zip", action="store_true", help="folder only (implies --no-setup)")
    ap.add_argument("--no-setup", action="store_true", help="skip BusTap-setup.exe")
    ap.add_argument("--setup-only", action="store_true", help="only rebuild BusTap-setup.exe from the existing zip")
    a = ap.parse_args(argv)
    if not sys.platform.startswith("win"):
        raise SystemExit("error: the portable package is for Windows; build it on Windows")
    out = os.path.abspath(a.out)
    if not a.setup_only:
        ws = None if a.no_wireshark else find_wireshark(a.wireshark)
        build(out, ws, a.python, not a.no_zip)
    if a.setup_only or not (a.no_zip or a.no_setup):
        z = os.path.join(out, NAME + ".zip")
        if not os.path.isfile(z):
            raise SystemExit(f"error: {z} not found; build the package first")
        make_setup(z, out)


if __name__ == "__main__":
    main()
