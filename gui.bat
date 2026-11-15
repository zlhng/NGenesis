@echo off
rem Open the BusTap GUI from source without installing (uses .venv when there is one).
setlocal
set "PYTHONPATH=%~dp0;%PYTHONPATH%"
set "PYW=pythonw"
if exist "%~dp0.venv\Scripts\pythonw.exe" set "PYW=%~dp0.venv\Scripts\pythonw.exe"
start "" "%PYW%" -m bustap.gui
