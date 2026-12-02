@echo off
cd /d "%~dp0"
".venv\Scripts\python.exe" -m pytest -q tests\test_target_app.py tests\test_soc_pipeline.py
pause
