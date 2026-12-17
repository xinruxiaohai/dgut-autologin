@echo off
cd /d "%~dp0"
title DGUT AutoLogin - Watchdog
echo Installing watchdog (runs every 5 minutes)...
schtasks /Create /TN "DGUTAutoLogin-Watchdog" /TR "\"%~dp0watchdog.bat\"" /SC MINUTE /MO 5 /F
echo.
pause
