@echo off
rem Open the BusTap GUI from source (no console window). Right-click > Run as administrator
rem for the Connect tab and USB capture. Uses .venv when there is one.
setlocal
set "PYTHONPATH=%~dp0;%PYTHONPATH%"
set "PYW=pythonw"
if exist "%~dp0.venv\Scripts\pythonw.exe" set "PYW=%~dp0.venv\Scripts\pythonw.exe"
cd /d "%~dp0"
start "" "%PYW%" -m bustap gui
