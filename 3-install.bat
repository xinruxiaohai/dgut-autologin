@echo off
cd /d "%~dp0"
title DGUT AutoLogin - Install
set "PY=python"
where python >nul 2>nul || set "PY=py -3"
%PY% dgut_autologin.py --install
echo.
%PY% dgut_autologin.py --status
echo.
pause
