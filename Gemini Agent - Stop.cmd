@echo off
powershell.exe -NoProfile -File "%~dp0start.ps1" -Stop
exit /b %errorlevel%
