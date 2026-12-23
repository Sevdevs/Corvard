#!/usr/bin/env bash
# Start Elucetic on macOS or Linux. The Windows equivalent is start_windows.bat.
# Everything runs in Docker, so the only requirement is Docker itself.
set -euo pipefail
cd "$(dirname "$0")"

if ! docker info >/dev/null 2>&1; then
  echo "Docker is not running. Start Docker and try again." >&2
  exit 1
fi

echo "Building and starting Elucetic..."
echo "The first run downloads the scanner tools into the image and can take a few minutes."
docker compose up -d --build

echo
echo "Elucetic is running at http://127.0.0.1:8765"
echo "Shut it down with:  docker compose down"
