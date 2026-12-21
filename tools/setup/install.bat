@echo off
rem Started by BusTap-setup.exe from its temporary folder. Arguments go to install.ps1 (e.g. -Quiet).
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0install.ps1" %*
exit /b %errorlevel%
