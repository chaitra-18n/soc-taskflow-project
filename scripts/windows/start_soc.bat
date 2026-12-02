@echo off
cd /d "%~dp0..\.."
title Sentinel SOC - port 5000
".venv\Scripts\python.exe" -m soc_platform.backend.app
echo.
echo The SOC stopped. Read the messages above, then close this window.
pause
