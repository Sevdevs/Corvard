"""Find and stop running Corvard processes, from any release folder.

Window titles can't be used for this: when Windows Terminal hosts the
console, the title belongs to the terminal, not to Corvard's processes, so
`taskkill /FI "WINDOWTITLE ..."` silently matches nothing. Matching on each
process's own command line is reliable everywhere."""

from __future__ import annotations

import os
from dataclasses import dataclass

import psutil

CONTROL_COMMANDS = {"stop", "takeover", "status"}


@dataclass
class CorvardProcess:
    pid: int
    role: str  # "web app" | "worker"
    folder: str


def classify(cmdline: list[str]) -> str | None:
    """Return the Corvard role for a command line, or None if it isn't Corvard."""
    args = [a.lower() for a in cmdline]
    if not args:
        return None
    for i, a in enumerate(args[:-1]):
        if a == "-m" and args[i + 1] == "corvard":
            # `python -m corvard stop` etc. is this control tool, not the app.
            rest = args[i + 2:]
            if rest and rest[0] in CONTROL_COMMANDS:
                return None
            return "web app"
    if "celery" in args and any(a == "corvard.worker" for a in args):
        return "worker"
    return None


def find_processes() -> list[CorvardProcess]:
    me = os.getpid()
    ancestors = set()
    try:
        ancestors = {p.pid for p in psutil.Process(me).parents()}
    except psutil.Error:
        pass
    found: list[CorvardProcess] = []
    for p in psutil.process_iter(["pid", "cmdline"]):
        if p.info["pid"] == me or p.info["pid"] in ancestors:
            continue
        role = classify(p.info.get("cmdline") or [])
        if role is None:
            continue
        try:
            folder = p.cwd()
        except psutil.Error:
            folder = "?"
        found.append(CorvardProcess(p.info["pid"], role, folder))
    # A venv launcher process and the interpreter it spawns share a command
    # line; only report the outermost of each pair.
    pids = {f.pid for f in found}
    outer = []
    for f in found:
        try:
            parent = psutil.Process(f.pid).ppid()
        except psutil.Error:
            parent = None
        if parent not in pids:
            outer.append(f)
    return outer


def kill_tree(pid: int) -> None:
    try:
        root = psutil.Process(pid)
    except psutil.Error:
        return
    procs = [root]
    try:
        procs += root.children(recursive=True)
    except psutil.Error:
        pass
    for p in reversed(procs):  # children (the scanning tools) first
        try:
            p.kill()
        except psutil.Error:
            pass
    psutil.wait_procs(procs, timeout=5)


def stop_all(verbose: bool = True) -> int:
    procs = find_processes()
    for p in procs:
        if verbose:
            print(f"  Stopping Corvard {p.role} (PID {p.pid}) running from {p.folder}")
        kill_tree(p.pid)
    if verbose and not procs:
        print("  No running Corvard processes found.")
    return len(procs)


def status() -> int:
    procs = find_processes()
    if not procs:
        print("No Corvard processes are running.")
    for p in procs:
        print(f"Corvard {p.role}: PID {p.pid}, folder {p.folder}")
    return len(procs)
