#!/usr/bin/env python3
"""Elucetic launcher — one command to run the whole stack with just Docker.

    Elucetic.bat start            (Windows: double-click, or run in a terminal)
    ./elucetic.sh start           (macOS / Linux / WSL)
    python eluceticctl.py start   (any platform)

Commands:
    start [--exploit-tools]   build + start the stack, wait until healthy, open the UI
    stop  [--wipe]            stop the stack (--wipe also drops its data volumes)
    status                    show container + API health
    logs  [service...]        follow logs (optionally for named services)
    update                    git pull + rebuild + restart
    lab   [args...]           run the end-to-end lab (passes args to lab/run.py)

Only Docker is required on the host. `start` builds the core scanning image by
default; add --exploit-tools to bake in Metasploit + OWASP ZAP so the exploit
verification actions can run (a larger, slower first build). `lab` always builds
with the exploit tools.
"""
import argparse
import os
import pathlib
import platform
import shutil
import subprocess
import sys
import time
import urllib.request
import webbrowser

REPO = pathlib.Path(__file__).resolve().parent
URL = "http://127.0.0.1:8765"
HEALTH = URL + "/api/system/health"


def say(msg):
    print(f"[elucetic] {msg}", flush=True)


def die(msg, code=1):
    print(f"[elucetic] {msg}", file=sys.stderr, flush=True)
    raise SystemExit(code)


def run(cmd, *, env=None, check=True, capture=False):
    full = dict(os.environ, **(env or {}))
    if capture:
        p = subprocess.run(cmd, cwd=REPO, env=full, text=True,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    else:
        p = subprocess.run(cmd, cwd=REPO, env=full)
    if check and p.returncode != 0:
        die(f"command failed ({p.returncode}): {' '.join(cmd)}"
            + (("\n" + (p.stdout or "")) if capture else ""))
    return p


def docker_ok():
    try:
        return subprocess.run(["docker", "info"], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL).returncode == 0
    except FileNotFoundError:
        die("Docker is not installed or not on PATH. Install Docker Desktop and retry.")


def ensure_docker():
    if docker_ok():
        return
    system = platform.system()
    if system == "Windows":
        say("Docker isn't running — starting Docker Desktop...")
        candidates = [
            os.path.expandvars(r"%ProgramFiles%\Docker\Docker\Docker Desktop.exe"),
            os.path.expandvars(r"%LocalAppData%\Docker\Docker\Docker Desktop.exe"),
        ]
        exe = next((c for c in candidates if os.path.exists(c)), None)
        if exe:
            subprocess.Popen([exe], close_fds=True)
        else:
            die("Couldn't find Docker Desktop. Start it manually, then retry.")
    elif system == "Darwin":
        say("Docker isn't running — starting Docker Desktop...")
        subprocess.run(["open", "-a", "Docker"], check=False)
    else:
        die("Docker isn't running. Start the Docker daemon and retry.")

    say("Waiting for Docker to come up (up to 5 min)...")
    deadline = time.time() + 300
    while time.time() < deadline:
        if docker_ok():
            say("Docker is ready.")
            return
        time.sleep(5)
    die("Docker didn't become ready in time. Start it manually and retry.")


def compose(*args):
    return ["docker", "compose", *args]


def wait_healthy(timeout=300):
    say(f"Waiting for the API to report healthy (up to {timeout // 60} min)...")
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(HEALTH, timeout=5) as r:
                if r.status == 200:
                    return True
        except Exception as e:  # not up yet
            last = type(e).__name__
        time.sleep(4)
    say(f"API not healthy yet (last: {last}). It may still be starting — check `status`.")
    return False


def cmd_start(args):
    ensure_docker()
    env = {"ELUCETIC_INSTALL_EXPLOIT_TOOLS": "true"} if args.exploit_tools else {}
    if args.exploit_tools:
        say("Building with exploit tools (Metasploit + OWASP ZAP) — the first build is large.")
    else:
        say("Building the core stack. (Add --exploit-tools to enable exploit verification.)")
    run(compose("up", "-d", "--build"), env=env)
    if wait_healthy():
        say(f"Elucetic is up at {URL}")
        try:
            webbrowser.open(URL)
        except Exception:
            pass
    say("Stop it with:  Elucetic.bat stop   (or ./elucetic.sh stop)")


def cmd_stop(args):
    if not docker_ok():
        die("Docker isn't running; nothing to stop.")
    run(compose("down", *(["-v"] if args.wipe else [])), check=False)
    say("Stopped." + (" Data volumes removed." if args.wipe else ""))


def cmd_status(args):
    if not docker_ok():
        die("Docker isn't running.")
    run(compose("ps"), check=False)
    try:
        with urllib.request.urlopen(HEALTH, timeout=5) as r:
            import json
            body = json.loads(r.read().decode() or "{}")
            say(f"API healthy — version {body.get('version', '?')} at {URL}")
    except Exception:
        say(f"API not responding at {URL} (not started, or still coming up).")


def cmd_logs(args):
    if not docker_ok():
        die("Docker isn't running.")
    run(compose("logs", "-f", "--tail", "100", *args.service), check=False)


def cmd_update(args):
    if shutil.which("git") and (REPO / ".git").exists():
        say("Pulling latest code...")
        run(["git", "pull", "--ff-only"], check=False)
    else:
        say("Not a git checkout — skipping pull.")
    env = {"ELUCETIC_INSTALL_EXPLOIT_TOOLS": "true"} if args.exploit_tools else {}
    ensure_docker()
    run(compose("up", "-d", "--build"), env=env)
    wait_healthy()
    say("Updated.")


def cmd_lab(args):
    # The lab needs the exploit tools; run.py builds them in. Pass through any args.
    run([sys.executable, str(REPO / "lab" / "run.py"), *args.rest])


def main():
    ap = argparse.ArgumentParser(prog="elucetic", description="Elucetic launcher.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("start", help="build + start the stack and open the UI")
    p.add_argument("--exploit-tools", action="store_true",
                   help="bake in Metasploit + OWASP ZAP (larger, slower first build)")
    p.set_defaults(func=cmd_start)

    p = sub.add_parser("stop", help="stop the stack")
    p.add_argument("--wipe", action="store_true", help="also drop data volumes")
    p.set_defaults(func=cmd_stop)

    sub.add_parser("status", help="show container + API health").set_defaults(func=cmd_status)

    p = sub.add_parser("logs", help="follow logs")
    p.add_argument("service", nargs="*", help="limit to these services")
    p.set_defaults(func=cmd_logs)

    p = sub.add_parser("update", help="git pull + rebuild + restart")
    p.add_argument("--exploit-tools", action="store_true")
    p.set_defaults(func=cmd_update)

    p = sub.add_parser("lab", help="run the end-to-end lab")
    p.add_argument("rest", nargs=argparse.REMAINDER, help="args passed to lab/run.py")
    p.set_defaults(func=cmd_lab)

    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
