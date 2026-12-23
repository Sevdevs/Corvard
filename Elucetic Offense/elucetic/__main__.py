"""Launch the Elucetic API + UI:  python -m elucetic"""

from __future__ import annotations

import socket
import sys
import threading
import webbrowser

import uvicorn

from . import __version__
from .config import get_settings

LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def _port_in_use(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


def main() -> int:
    command = sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else ""
    if command in ("stop", "takeover", "status"):
        from . import control

        if command == "status":
            control.status()
            return 0
        if command == "takeover":
            # Starting a release replaces whatever Elucetic is already running,
            # from this folder or any other, so two never share the queue.
            if control.find_processes():
                print("Another Elucetic is already running; stopping it so this release can take over:")
                control.stop_all()
            return 0
        control.stop_all()
        return 0
    if command:
        print(f"Unknown command: {command}. Use: python -m elucetic [stop|takeover|status]")
        return 2

    settings = get_settings()
    if settings.host not in LOOPBACK:
        print(f"Refusing to listen on {settings.host}: Elucetic only binds to localhost.")
        return 2
    if _port_in_use(settings.host, settings.port):
        # This is exactly the "which copy am I talking to?" trap: say so loudly
        # instead of letting an old instance silently keep serving.
        print(f"Port {settings.port} is already in use. Another Elucetic (or another program) is running.")
        print("Close it first, or set ELUCETIC_PORT to a different port in .env.")
        return 1
    url = f"http://127.0.0.1:{settings.port}"
    print(f"\n  Elucetic {__version__}  ->  {url}\n")
    if "--no-browser" not in sys.argv:
        threading.Timer(1.5, lambda: webbrowser.open(url)).start()
    uvicorn.run("elucetic.main:app", host=settings.host, port=settings.port, log_level="warning")
    return 0


if __name__ == "__main__":
    sys.exit(main())
