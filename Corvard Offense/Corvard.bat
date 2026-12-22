@echo off
REM Corvard launcher for Windows. Double-click to start, or run with a command:
REM   Corvard.bat start      Corvard.bat stop      Corvard.bat status
REM   Corvard.bat logs       Corvard.bat lab       Corvard.bat update
cd /d "%~dp0"
if "%~1"=="" (
    python corvardctl.py start
) else (
    python corvardctl.py %*
)
echo.
pause
