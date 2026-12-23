@echo off
REM Elucetic launcher for Windows. Double-click to start, or run with a command:
REM   Elucetic.bat start      Elucetic.bat stop      Elucetic.bat status
REM   Elucetic.bat logs       Elucetic.bat lab       Elucetic.bat update
cd /d "%~dp0"
if "%~1"=="" (
    python eluceticctl.py start
) else (
    python eluceticctl.py %*
)
echo.
pause
