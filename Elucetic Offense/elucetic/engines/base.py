"""Common engine-adapter interface and the process runner every adapter uses.

Each adapter only knows how to (1) find and identify its binary, (2) build a
command line, (3) read progress out of its console output, and (4) parse its
native output file into Elucetic's unified finding/asset shapes. Running,
streaming, cancelling and time-limiting the process is shared code here, so
every tool behaves the same way under the orchestrator."""

from __future__ import annotations

import os
import queue
import re
import shutil
import subprocess
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

try:
    import psutil
except ImportError:  # pragma: no cover - psutil is in requirements
    psutil = None

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_SPLIT_RE = re.compile(r"[\r\n]+")


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def cvss_bucket(score: float | None) -> str:
    if score is None:
        return "info"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


@dataclass
class FindingData:
    title: str
    severity: str
    target: str
    check_id: str  # stable identifier of the check (template id, port, path...)
    category: str = ""
    description: str = ""
    evidence: str = ""
    matched_at: str = ""
    cvss: float | None = None
    cve: str = ""
    references: list[str] = field(default_factory=list)
    severity_source: str = ""


@dataclass
class AssetData:
    value: str
    kind: str  # domain | ip | url
    source: str
    service: str | None = None


@dataclass
class EngineResult:
    findings: list[FindingData] = field(default_factory=list)
    assets: list[AssetData] = field(default_factory=list)
    # Data handed to later-stage engines, e.g. {"live_urls": [...]}
    outputs: dict = field(default_factory=dict)


@dataclass
class EngineContext:
    target: str  # as entered by the user (normalised host for most tools)
    host: str
    is_ip: bool
    options: dict
    workdir: Path
    wordlist: Path
    upstream: dict = field(default_factory=dict)
    # Validated HTTP auth headers ("Name: value") for authenticated web-app
    # testing. Empty for an unauthenticated scan. Set once by the orchestrator
    # and sent by every web engine; recon/TLS/port engines ignore it.
    auth_headers: list[str] = field(default_factory=list)

    def header_args(self, flag: str = "-H") -> list[str]:
        """Auth headers as repeated CLI args, e.g. ['-H', 'Cookie: ...'].
        gowitness uses a different flag name, so it is a parameter."""
        args: list[str] = []
        for h in self.auth_headers:
            args += [flag, h]
        return args

    def base_urls(self) -> list[str]:
        """Live web roots: from httpx when it ran, otherwise a best guess."""
        live = self.upstream.get("live_urls") or []
        roots = [u for u in live if _same_host(u, self.host)]
        if roots:
            return roots
        if "://" in self.target:
            return [self.target.rstrip("/")]
        # httpx didn't run, so we don't know which scheme is live: try both.
        host = f"[{self.host}]" if ":" in self.host else self.host  # IPv6
        return [f"https://{host}", f"http://{host}"]

    def web_targets(self, limit: int = 2000, by_path: bool = False) -> list[str]:
        """Every in-scope URL worth testing: the live roots plus whatever
        katana crawled. Deduped, order-stable, same-host only, capped.

        With by_path=True, URLs that differ only in their query string or
        fragment collapse to one (the first seen). A crawl of a real app
        yields hundreds of query-string variants of the same few endpoints;
        testing each one multiplies a scanner's request volume with almost no
        extra coverage, so per-path testing keeps the load proportionate."""
        seen: dict[str, None] = {}   # the URLs we return, order-stable
        keys: set[str] = set()       # dedupe keys (path-only when by_path)

        def key_for(u: str) -> str:
            if not by_path:
                return u
            p = urlsplit(u)
            return f"{p.scheme}://{(p.hostname or '').lower()}:{p.port or ''}{p.path or '/'}"

        for u in self.base_urls():
            k = key_for(u)
            if k not in keys:
                keys.add(k)
                seen.setdefault(u, None)
        for u in self.upstream.get("crawled_urls") or []:
            if not _same_host(u, self.host):
                continue
            k = key_for(u)
            if k in keys:
                continue
            keys.add(k)
            seen.setdefault(u, None)
            if len(seen) >= limit:
                break
        return list(seen)


def _same_host(url: str, host: str) -> bool:
    return (urlsplit(url).hostname or "").lower() == host.lower()


class EngineSkip(Exception):
    """Raised from build_command when there is genuinely nothing for this
    engine to do (e.g. dnsx with no subdomains to resolve). The run is
    marked 'skipped' with this reason, not 'failed'."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class Engine(ABC):
    id: str
    name: str
    binary: str
    category: str
    description: str
    homepage: str
    stage: int = 1
    domain_only: bool = False  # e.g. subfinder can't enumerate an IP
    needs_web: bool = False  # only useful against a live web service
    version_args: tuple[str, ...] = ("-version",)
    # Regex the version output must match, so an unrelated program that
    # happens to share the binary name (Python's own `httpx` CLI, say) is
    # never mistaken for the real tool.
    signature: re.Pattern = re.compile(r".")

    _cache: dict = {}

    # ---- discovery --------------------------------------------------------
    def candidate_paths(self, tools_dir: Path) -> list[Path]:
        names = [self.binary + (".exe" if os.name == "nt" else "")]
        if os.name == "nt":
            names.append(self.binary)
        found: list[Path] = []
        for n in names:
            p = tools_dir / n
            if p.is_file():
                found.append(p)
        on_path = shutil.which(self.binary)
        if on_path:
            found.append(Path(on_path))
        if self.id == "nmap" and os.name == "nt":
            for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")):
                if base:
                    p = Path(base) / "Nmap" / "nmap.exe"
                    if p.is_file():
                        found.append(p)
        return found

    def locate(self, tools_dir: Path) -> tuple[Path | None, str | None]:
        """Return (path, version) for the first candidate whose version output
        matches this tool's signature."""
        for path in self.candidate_paths(tools_dir):
            version = self._probe_version(path)
            if version is not None:
                return path, version
        return None, None

    def _probe_version(self, path: Path) -> str | None:
        try:
            key = (str(path), path.stat().st_mtime)
        except OSError:
            return None
        if key in Engine._cache:
            return Engine._cache[key]
        version = None
        try:
            r = subprocess.run(
                [str(path), *self.version_args],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                **_popen_flags(),
            )
            out = strip_ansi((r.stdout or "") + "\n" + (r.stderr or ""))
            if self.signature.search(out):
                version = self.extract_version(out)
        except (OSError, subprocess.SubprocessError):
            # Too slow just now (a PC busy starting up), or not runnable. Not
            # remembered, or the tool would count as missing until a restart.
            return None
        Engine._cache[key] = version
        return version

    def extract_version(self, output: str) -> str:
        m = re.search(r"v?(\d+\.\d+(?:\.\d+)?)", output)
        return m.group(1) if m else "unknown"

    # ---- execution --------------------------------------------------------
    def validate_options(self, options: dict) -> dict:
        return {}

    @abstractmethod
    def build_command(self, ctx: EngineContext, exe: Path) -> list[str]: ...

    def parse_progress(self, line: str) -> tuple[int | None, str] | None:
        return None

    @abstractmethod
    def parse_results(self, ctx: EngineContext) -> EngineResult: ...

    def produced_valid_output(self, ctx: EngineContext) -> bool:
        """Did the tool write a complete, parseable output artifact?

        The orchestrator fails a run when the process exits non-zero and no
        findings were stored. Some tools exit non-zero for reasons that are
        not failures — sslyze returns 1 when a server is merely not compliant
        with its default TLS policy, even though the scan completed and the
        JSON report is intact (a clean server then legitimately yields zero
        findings). An engine overrides this to confirm, from its own output
        file, that the run actually completed, so a benign non-zero exit is
        not reported to the operator as a failure. Default: no opinion."""
        return False


# ---- process runner -------------------------------------------------------

def _popen_flags() -> dict:
    if os.name == "nt":
        return {
            "creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            | getattr(subprocess, "CREATE_NO_WINDOW", 0)
        }
    return {"start_new_session": True}


def kill_tree(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    if psutil is not None:
        try:
            parent = psutil.Process(proc.pid)
            children = parent.children(recursive=True)
            for c in children:
                try:
                    c.kill()
                except psutil.Error:
                    pass
            parent.kill()
        except psutil.Error:
            pass
    else:  # pragma: no cover
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


@dataclass
class ProcessOutcome:
    return_code: int | None
    reason: str  # completed | cancelled | timed_out
    tail: list[str]


def run_process(
    cmd: list[str],
    *,
    cwd: Path,
    log_path: Path,
    on_line: Callable[[str], None],
    should_cancel: Callable[[], bool],
    timeout_seconds: float,
    cancel_poll: float = 0.5,
    on_start: Callable[[int], None] | None = None,
) -> ProcessOutcome:
    """Run a tool, streaming every console line (split on \\r and \\n, ANSI
    stripped) to ``on_line`` while enforcing cancellation and a hard deadline.
    Output is never allowed to block the supervisor."""
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        bufsize=0,
        **_popen_flags(),
    )
    if on_start is not None:
        try:
            on_start(proc.pid)
        except Exception:
            pass
    lines: queue.Queue = queue.Queue()
    done = threading.Event()
    tail: list[str] = []

    def reader():
        buf = ""
        try:
            with open(log_path, "a", encoding="utf-8", errors="replace") as log:
                while True:
                    chunk = proc.stdout.read(4096)
                    if not chunk:
                        break
                    text = chunk.decode("utf-8", errors="replace")
                    log.write(strip_ansi(text))
                    log.flush()
                    buf += text
                    parts = _SPLIT_RE.split(buf)
                    buf = parts.pop()  # keep any partial line
                    for p in parts:
                        clean = strip_ansi(p).strip()
                        if clean:
                            lines.put(clean)
                if buf.strip():
                    lines.put(strip_ansi(buf).strip())
        except (OSError, ValueError):
            pass
        finally:
            done.set()

    t = threading.Thread(target=reader, name=f"elucetic-reader-{proc.pid}", daemon=True)
    t.start()

    deadline = time.monotonic() + max(1.0, timeout_seconds)
    next_cancel_check = 0.0
    reason = "completed"

    def drain(block_for: float = 0.0):
        end = time.monotonic() + block_for
        while True:
            remaining = end - time.monotonic()
            try:
                item = lines.get(timeout=max(0.0, remaining)) if remaining > 0 else lines.get_nowait()
            except queue.Empty:
                return
            tail.append(item)
            if len(tail) > 60:
                del tail[:-60]
            try:
                on_line(item)
            except Exception:
                # A parsing bug in one adapter must never wedge the scan.
                pass

    while True:
        drain(0.25)
        if proc.poll() is not None and done.is_set():
            break
        if proc.poll() is not None and not done.is_set():
            # Process exited but a grandchild may still hold the pipe open.
            done.wait(timeout=2.0)
            break
        now = time.monotonic()
        if now >= deadline:
            reason = "timed_out"
            kill_tree(proc)
            break
        if now >= next_cancel_check:
            next_cancel_check = now + cancel_poll
            try:
                if should_cancel():
                    reason = "cancelled"
                    kill_tree(proc)
                    break
            except Exception:
                pass

    done.wait(timeout=2.0)
    drain()
    try:
        rc = proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        kill_tree(proc)
        rc = proc.poll()
    return ProcessOutcome(rc, reason, tail)
