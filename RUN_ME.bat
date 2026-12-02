@echo off
setlocal EnableExtensions
cd /d "%~dp0"
title Sentinel SOC - setup and launch
echo ============================================================
echo  AI-Driven Multi-Agent Cyber Threat Detection - launcher
echo ============================================================

set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY (where python >nul 2>nul && set "PY=python")
if not defined PY (
  echo [!] Python 3.10+ was not found.
  echo     Install it from https://www.python.org/downloads/ and tick "Add python.exe to PATH", then run this file again.
  pause & exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
  echo [1/4] Creating virtual environment .venv ...
  %PY% -m venv .venv || (echo [!] Could not create the virtual environment. & pause & exit /b 1)
)
set "VPY=%~dp0.venv\Scripts\python.exe"

echo [2/4] Installing Python packages (first run takes a few minutes) ...
"%VPY%" -m pip install --disable-pip-version-check -q -r requirements.txt || (echo [!] pip install failed - check your internet connection. & pause & exit /b 1)

if not exist ".env" copy ".env.example" ".env" >nul

echo [3/4] Preparing databases and accounts ...
"%VPY%" scripts\init_db.py || (echo [!] Database setup failed. & pause & exit /b 1)

echo [4/4] Starting services in separate windows ...
start "TaskFlow target app - port 5001" cmd /k call "%~dp0scripts\windows\start_target.bat"
timeout /t 3 /nobreak >nul
start "Mock n8n webhook - port 5678" cmd /k call "%~dp0scripts\windows\start_mock_n8n.bat"

echo.
echo     The SOC needs Administrator rights for live packet capture (Npcap).
echo     Click YES on the Windows prompt. If you click NO it still runs, in telemetry mode.
powershell -NoProfile -Command "try { Start-Process -FilePath '%~dp0scripts\windows\start_soc.bat' -Verb RunAs -ErrorAction Stop; exit 0 } catch { exit 1 }"
if errorlevel 1 (
  echo     Elevation declined - starting the SOC without packet capture.
  start "Sentinel SOC - port 5000" cmd /k call "%~dp0scripts\windows\start_soc.bat"
)

echo.
echo Waiting for the services to come up ...
timeout /t 10 /nobreak >nul
start "" "http://127.0.0.1:5001"
start "" "http://127.0.0.1:5000"

echo.
echo ============================================================
echo  TaskFlow (target app):  http://127.0.0.1:5001
echo  Sentinel SOC dashboard: http://127.0.0.1:5000
echo.
echo  SOC sign-in:
type "soc_platform\instance\initial_credentials.txt"
echo.
echo  TaskFlow admin:
type "target_app\instance\initial_admin_credentials.txt"
echo.
echo  Generate traffic / attacks:  double-click run_demo_attacks.bat
echo  Stop everything: close the three service windows.
echo ============================================================
pause
