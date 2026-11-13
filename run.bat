@echo off
rem Run BusTap from source without installing: run.bat doctor
setlocal
set "PYTHONPATH=%~dp0;%PYTHONPATH%"
python -m bustap %*
