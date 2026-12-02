@echo off
setlocal
cd /d "%~dp0"
title Sentinel SOC - network attack demo (lab only, targets 127.0.0.1)
set "VPY=%~dp0.venv\Scripts\python.exe"
if not exist "%VPY%" (echo Run RUN_ME.bat first. & pause & exit /b 1)
rem Port scans are only visible with Npcap (loopback support) and the SOC running as Administrator.
set "B=%RANDOM:~-1%"
set /a B=B+60
echo Attacker IPs use 127.0.%B%.x (fresh block per run).
echo.
echo [1/3] Port scan, ports 1-600, from 127.0.%B%.88 ...
"%VPY%" -m attack_sim.port_scan --source-ip 127.0.%B%.88 --ports 1-600 --delay 0.005
echo [2/3] SYN (half-open) scan from 127.0.%B%.89 (needs Npcap + Administrator) ...
"%VPY%" -m attack_sim.port_scan --source-ip 127.0.%B%.89 --ports 1-300 --syn
echo [3/3] Connection burst / DoS from 127.0.%B%.99 ...
"%VPY%" -m attack_sim.conn_burst --source-ip 127.0.%B%.99 --connections 300 --seconds 8
echo.
echo Done. Open http://127.0.0.1:5000 - Network page (flows per port), then Incidents / Alerts:
echo   127.0.%B%.88 Port Scan   127.0.%B%.89 SYN / Half-open Scan   127.0.%B%.99 Traffic Flood / DoS
pause
