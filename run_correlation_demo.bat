@echo off
setlocal
cd /d "%~dp0"
title Sentinel SOC - network + application correlation demo (lab only)
set "VPY=%~dp0.venv\Scripts\python.exe"
if not exist "%VPY%" (echo Run RUN_ME.bat first. & pause & exit /b 1)
rem Fresh IP per run so this run doesn't merge into an earlier open incident.
set "OCT=%RANDOM:~-2%"
set "IP=127.0.5%OCT:~-1%.%OCT%"
echo Attacker IP for this run: %IP%
echo.
echo [1/3] Application layer: brute force against 'admin' ...
"%VPY%" -m attack_sim.brute_force --source-ip %IP% --username admin --attempts 40 --rate 8
echo [2/3] Network layer: connection burst from the SAME IP ...
"%VPY%" -m attack_sim.conn_burst --source-ip %IP% --connections 300 --seconds 8
echo [3/3] Application layer: injection / admin probing from the SAME IP ...
"%VPY%" -m attack_sim.web_attacks --source-ip %IP% --requests 24
echo.
echo Done. In http://127.0.0.1:5000 open Alerts / Incidents, pick the incident for %IP%:
echo   - it counts both network and application events
echo   - rule brute_force_correlated, severity raised for cross-layer evidence
echo   - the explanation lists the Network Agent and Application Agent findings
pause
