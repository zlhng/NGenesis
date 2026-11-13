@echo off
rem Open the BusTap GUI from source (no console window). Right-click > Run as administrator
rem for the Connect tab and USB capture.
setlocal
set "PYTHONPATH=%~dp0;%PYTHONPATH%"
cd /d "%~dp0"
start "" pythonw -m bustap gui
