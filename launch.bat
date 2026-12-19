@echo off
title C: Drive Cache Scanner & Cleaner
cd /d "%~dp0"

where py >nul 2>nul
if %errorlevel%==0 (
    py -3 server.py
    goto :end
)

where python >nul 2>nul
if %errorlevel%==0 (
    python server.py
    goto :end
)

echo Python 3 was not found in PATH.
echo Please install Python 3.10+ from https://www.python.org/downloads/
pause

:end
