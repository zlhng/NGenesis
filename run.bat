@echo off
rem Run BusTap from source without installing: run.bat doctor  (uses .venv when there is one)
setlocal
set "PYTHONPATH=%~dp0;%PYTHONPATH%"
set "PY=python"
if exist "%~dp0.venv\Scripts\python.exe" set "PY=%~dp0.venv\Scripts\python.exe"
"%PY%" -m bustap %*
