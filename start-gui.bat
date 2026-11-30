@echo off
rem Launch the pindrift desktop monitor from this repository's virtual environment.
setlocal

set "ROOT=%~dp0"
set "GUI=%ROOT%.venv\Scripts\pindrift-gui.exe"

if not exist "%GUI%" (
    echo pindrift GUI launcher not found: %GUI%
    echo.
    echo Set up the environment first:
    echo   python -m venv .venv
    echo   .venv\Scripts\python -m pip install -e ".[desktop]"
    exit /b 1
)

start "" "%GUI%"
endlocal
