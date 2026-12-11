@echo off
REM Convenience wrapper for Windows. Runs the lab orchestrator from the repo
REM root and keeps the window open afterwards. Pass the same flags as run.py,
REM e.g.  lab\run.bat --profile fast
cd /d "%~dp0\.."
python lab\run.py %*
echo.
pause
