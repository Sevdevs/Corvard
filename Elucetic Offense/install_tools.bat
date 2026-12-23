@echo off
cd /d "%~dp0"
title Elucetic tool installer
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install_tools.ps1"
echo.
pause
