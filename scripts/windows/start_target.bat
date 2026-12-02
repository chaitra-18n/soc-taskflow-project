@echo off
cd /d "%~dp0..\.."
title TaskFlow target app - port 5001
".venv\Scripts\python.exe" -m target_app.backend.app
