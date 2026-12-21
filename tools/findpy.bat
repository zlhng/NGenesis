@echo off
rem Sets PY and PYW (already quoted, use them as %PY% / %PYW%) to a Python that exists for the
rem CURRENT Windows user. A .venv stores the absolute path of the Python that made it
rem (C:\Users\<who made it>\...), so it is used only while that Python is still there.
rem Fallbacks: py launcher, %LOCALAPPDATA%\Programs\Python\Python3*, then python on PATH.
set "PY="
set "PYW="
set "VHOME="
for %%I in ("%~dp0..") do set "BT_ROOT=%%~fI"
set "VENV=%BT_ROOT%\.venv"
if not exist "%VENV%\pyvenv.cfg" goto novenv
for /f "tokens=1,* delims==" %%A in ('%SystemRoot%\System32\findstr.exe /b /c:"home" "%VENV%\pyvenv.cfg"') do set "VHOME=%%B"
if defined VHOME set "VHOME=%VHOME:~1%"
if defined VHOME if exist "%VHOME%\python.exe" if exist "%VENV%\Scripts\python.exe" (
    set PY="%VENV%\Scripts\python.exe"
    set PYW="%VENV%\Scripts\pythonw.exe"
    goto :eof
)
if defined VHOME echo note: .venv was made with a Python this user does not have (%VHOME%); using this user's Python. 1>&2
if defined VHOME echo       To recreate it: py -m venv --clear .venv  then  .venv\Scripts\pip install pyserial 1>&2
:novenv
%SystemRoot%\System32\where.exe py >nul 2>nul
if not errorlevel 1 (
    set "PY=py -3"
    set "PYW=pyw -3"
    goto :eof
)
for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python3*") do if exist "%%D\python.exe" (
    set PY="%%D\python.exe"
    set PYW="%%D\pythonw.exe"
)
if defined PY goto :eof
set "PY=python"
set "PYW=pythonw"
