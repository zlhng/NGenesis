@echo off
rem Run BusTap from source without installing: run.bat doctor
rem Uses .venv when its Python exists for this user, else this user's own Python (tools\findpy.bat).
setlocal
set "PYTHONPATH=%~dp0;%PYTHONPATH%"
call "%~dp0tools\findpy.bat"
%PY% -m bustap %*
