@echo off
cd /d "%~dp0"
title DGUT AutoLogin - Uninstall
set "PY=python"
where python >nul 2>nul || set "PY=py -3"
%PY% dgut_autologin.py --uninstall
echo.
pause
