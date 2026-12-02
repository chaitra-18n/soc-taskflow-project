@echo off
setlocal
cd /d "%~dp0"
title Sentinel SOC - demo traffic (lab only, targets 127.0.0.1)
set "VPY=%~dp0.venv\Scripts\python.exe"
if not exist "%VPY%" (echo Run RUN_ME.bat first. & pause & exit /b 1)
set "BLOCK=%RANDOM:~-1%"
set /a BLOCK=BLOCK+20
echo Attack source IPs use 127.0.%BLOCK%.x (fresh block per run).
echo.
echo [1/5] Benign users in the background (3 users, 3 minutes) ...
start "Benign users" /min "%VPY%" -m attack_sim.normal_users --users 3 --duration 180 --first-ip 10
timeout /t 15 /nobreak >nul
echo [2/5] Brute force against 'admin' ...
"%VPY%" -m attack_sim.brute_force --source-ip 127.0.%BLOCK%.66 --username admin --attempts 40 --rate 8
echo [3/5] Port scan 1-600 ...
"%VPY%" -m attack_sim.port_scan --source-ip 127.0.%BLOCK%.88 --ports 1-600 --delay 0.005
echo [4/5] Suspicious API requests ...
"%VPY%" -m attack_sim.web_attacks --source-ip 127.0.%BLOCK%.77 --requests 32
echo [5/5] Connection burst ...
"%VPY%" -m attack_sim.conn_burst --source-ip 127.0.%BLOCK%.99 --connections 300 --seconds 8
echo.
echo Done. Open http://127.0.0.1:5000 - Overview, Correlation, Threat Detection and Alerts.
pause
