@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set /p ELUCETIC_VER=<VERSION
title Elucetic [%ELUCETIC_VER%]

echo.
echo   ELUCETIC %ELUCETIC_VER%
echo   -------------------------------
echo.

REM Everything runs in Docker now: database, queue, API/UI and the scan worker
REM with all its tools. The only requirement on this machine is Docker Desktop.
docker info >nul 2>nul
if errorlevel 1 (
  echo ERROR: Docker is not running.
  echo Install Docker Desktop from https://www.docker.com/products/docker-desktop/ and start it, then run this again.
  pause
  exit /b 1
)

echo Building and starting Elucetic...
echo The first run downloads the scanner tools into the image and can take a few minutes.
docker compose up -d --build
if errorlevel 1 (
  echo ERROR: Could not start Elucetic. See the messages above.
  pause
  exit /b 1
)

echo.
echo Elucetic %ELUCETIC_VER% is running at http://127.0.0.1:8765
echo Use stop_windows.bat to shut it down. Your data is kept between runs.
timeout /t 3 >nul
start "" http://127.0.0.1:8765
