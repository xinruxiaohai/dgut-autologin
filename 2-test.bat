@echo off
cd /d "%~dp0"
title DGUT AutoLogin - Test
set "PY=python"
where python >nul 2>nul || set "PY=py -3"
%PY% dgut_autologin.py --once -v
set "RC=%ERRORLEVEL%"
echo.
echo Exit code: %RC%   (0 = online, 1 = failed)
echo Log file : %~dp0logs\autologin.log
echo.
pause
