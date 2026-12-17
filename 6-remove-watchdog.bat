@echo off
cd /d "%~dp0"
title DGUT AutoLogin - Remove Watchdog
schtasks /Delete /TN "DGUTAutoLogin-Watchdog" /F
echo.
pause
