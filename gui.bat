@echo off
rem Open the BusTap GUI from source (no console window). Right-click > Run as administrator
rem for the Connect tab and USB capture.
rem Uses .venv when its Python exists for this user, else this user's own Python (tools\findpy.bat).
setlocal
set "PYTHONPATH=%~dp0;%PYTHONPATH%"
call "%~dp0tools\findpy.bat"
cd /d "%~dp0"
start "" %PYW% -m bustap gui
