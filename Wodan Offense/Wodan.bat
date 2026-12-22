@echo off
REM Corvard launcher for Windows. Double-click to start, or run with a command:
REM   Wodan.bat start      Wodan.bat stop      Wodan.bat status
REM   Wodan.bat logs       Wodan.bat lab       Wodan.bat update
cd /d "%~dp0"
if "%~1"=="" (
    python wodanctl.py start
) else (
    python wodanctl.py %*
)
echo.
pause
