@echo off
setlocal
cd /d "%~dp0" || exit /b 1
set "PY=.venv\Scripts\python.exe"
if not exist "%PY%" (
    echo Creating local environment. Python 3.12 with Tk is recommended.
    python -m venv .venv || goto failure
)
"%PY%" -I -B -c "import mcp, win32job, tkinter, playwright, pyautogui" 2>nul
if errorlevel 1 (
    echo Installing project dependencies...
    "%PY%" -I -m pip install -r requirements.txt || goto failure
)
"%PY%" -B -E -s quick_tunnel.py
if not errorlevel 1 exit /b 0
:failure
echo Could not start Quick Tunnel. Check Python 3.12, Tk, cloudflared and the network.
pause
exit /b 1
