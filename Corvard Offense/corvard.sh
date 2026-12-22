#!/usr/bin/env bash
# Corvard launcher for macOS / Linux / WSL.
#   ./corvard.sh start     ./corvard.sh stop     ./corvard.sh status
#   ./corvard.sh logs      ./corvard.sh lab      ./corvard.sh update
cd "$(dirname "$0")" || exit 1
exec python3 corvardctl.py "${@:-start}"
