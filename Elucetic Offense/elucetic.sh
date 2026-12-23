#!/usr/bin/env bash
# Elucetic launcher for macOS / Linux / WSL.
#   ./elucetic.sh start     ./elucetic.sh stop     ./elucetic.sh status
#   ./elucetic.sh logs      ./elucetic.sh lab      ./elucetic.sh update
cd "$(dirname "$0")" || exit 1
exec python3 eluceticctl.py "${@:-start}"
