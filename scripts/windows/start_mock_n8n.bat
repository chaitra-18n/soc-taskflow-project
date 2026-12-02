@echo off
cd /d "%~dp0..\.."
title Mock n8n webhook - port 5678
".venv\Scripts\python.exe" scripts\mock_n8n.py
