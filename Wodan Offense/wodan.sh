#!/usr/bin/env bash
# Corvard launcher for macOS / Linux / WSL.
#   ./wodan.sh start     ./wodan.sh stop     ./wodan.sh status
#   ./wodan.sh logs      ./wodan.sh lab      ./wodan.sh update
cd "$(dirname "$0")" || exit 1
exec python3 wodanctl.py "${@:-start}"
