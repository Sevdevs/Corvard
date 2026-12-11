@echo off
setlocal
cd /d "%~dp0"
echo Stopping Wodan...
REM Stops the containers but keeps the named volumes, so scans, findings and
REM engagements are preserved for next time.
docker compose down
echo Done.
timeout /t 3 >nul
