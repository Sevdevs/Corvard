"""ffuf: fast content discovery (hidden paths, admin panels, exposed files)."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path
from urllib.parse import urlsplit

from .base import AssetData, Engine, EngineContext, EngineResult, FindingData

_PROGRESS_RE = re.compile(r"Progress:\s*\[(\d+)/(\d+)\]")
_RATE_RE = re.compile(r"::\s*(\d+)\s*req/sec")
_EXT_RE = re.compile(r"^(\.[a-z0-9]{1,8})(,\.[a-z0-9]{1,8})*$")

# Paths whose mere accessibility is a finding. (pattern, severity-if-200, why)
_SENSITIVE = [
    (re.compile(r"(^|/)\.git(/|$)"), "high", "Git repository metadata is exposed; source code and history may be downloadable."),
    (re.compile(r"(^|/)\.env(\.|$)"), "high", "Environment file exposed; these commonly contain secrets and credentials."),
    (re.compile(r"(^|/)\.(svn|hg)(/|$)"), "high", "Version-control metadata is exposed."),
    (re.compile(r"wp-config\.php\.(bak|old|save|txt)|config\.php\.(bak|old)", re.I), "high", "Backup of a configuration file is exposed."),
    (re.compile(r"\.(sql|bak|old|backup|zip|tar|tar\.gz|tgz|7z|rar)$", re.I), "medium", "Backup or archive file is downloadable."),
    (re.compile(r"(^|/)\.(htpasswd|htaccess|DS_Store)$", re.I), "medium", "Server or OS metadata file is exposed."),
    (re.compile(r"phpinfo|info\.php|server-status|server-info", re.I), "medium", "Diagnostic page discloses server configuration."),
    (re.compile(r"(^|/)(admin|administrator|wp-admin|phpmyadmin|pma|manager|console|cpanel|webadmin|adminer)", re.I), "low", "Administrative interface is reachable."),
]


# Made-up paths, asked for along with the wordlist. Whatever answers them is how
# the site treats an address that doesn't exist (a catch-all page, a firewall
# that refuses everything), so results that look the same are not discoveries.
# ffuf's own calibration misses paths inside folders and pages that repeat the
# address. Paths with a part starting with a dot get their own check, because
# many servers refuse all of those without looking whether they exist.
_MADE_UP = ("elucetic-nx-7f3kq", "elucetic-nx-a", "elucetic-nx-7f3kq2m9x1c8/", "elucetic-nx-b/elucetic-nx-41c", "elucetic-nx-9d2/x/elucetic-nx-long-name-here",
            "elucetic-nx-c.php", ".elucetic-nx-5t", ".elucetic-nx-d/elucetic-nx-e", "elucetic-nx-f/.elucetic-nx-g2h4")
_MADE_UP_RE = re.compile(r"elucetic-nx-")


def _has_dot_part(route: str) -> bool:
    return any(part.startswith(".") for part in route.split("/"))


def _number(value) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


class _NothingThere:
    """How each site answers addresses that don't exist, learnt from _MADE_UP."""

    def __init__(self, rows: list[tuple[str, str, dict]]):
        self._sizes: dict[tuple, set[int]] = {}
        for root, route, r in rows:
            if _MADE_UP_RE.search(route):
                self._sizes.setdefault(self._key(root, _has_dot_part(route), r), set()).add(_number(r.get("length")))

    @staticmethod
    def _key(root: str, dotted: bool, r: dict) -> tuple:
        return root, dotted, _number(r.get("status")), _number(r.get("words")), _number(r.get("lines"))

    def matches(self, root: str, route: str, r: dict) -> bool:
        for dotted in ((False, True) if _has_dot_part(route) else (False,)):
            sizes = self._sizes.get(self._key(root, dotted, r))
            # One size every time: the answer is fixed, so only that size counts.
            # Several sizes: the page repeats the address, so size means nothing.
            if sizes and (len(sizes) > 1 or _number(r.get("length")) in sizes):
                return True
        return False


class FfufEngine(Engine):
    id = "ffuf"
    name = "ffuf"
    binary = "ffuf"
    category = "Content discovery"
    description = "Brute-forces common paths to find hidden pages, admin panels and exposed files. Auto-calibrates against soft-404s."
    homepage = "https://github.com/ffuf/ffuf/releases"
    stage = 3
    needs_web = True
    version_args = ("-V",)
    signature = re.compile(r"ffuf version", re.I)

    def validate_options(self, options: dict) -> dict:
        def clamp(key, default, lo, hi):
            try:
                return max(lo, min(hi, int(options.get(key) or default)))
            except (TypeError, ValueError):
                return default

        ext = str(options.get("extensions") or "").replace(" ", "").lower()
        if ext and not _EXT_RE.match(ext):
            raise ValueError("ffuf extensions must look like .php,.bak")
        wordlist = str(options.get("wordlist") or "").strip()
        if wordlist and not Path(wordlist).is_file():
            raise ValueError(f"Wordlist not found: {wordlist}")
        return {
            "threads": clamp("threads", 40, 1, 200),
            "rate": clamp("rate", 150, 0, 5000),
            "extensions": ext,
            "wordlist": wordlist,
        }

    def build_command(self, ctx: EngineContext, exe: Path) -> list[str]:
        o = self.validate_options(ctx.options)
        roots = ctx.base_urls()[:5]
        urls_file = ctx.workdir / "ffuf-roots.txt"
        urls_file.write_text("\n".join(roots) + "\n", encoding="utf-8")
        wordlist = ctx.workdir / "ffuf-words.txt"
        with wordlist.open("wb") as out:
            out.write(("\n".join(_MADE_UP) + "\n").encode())
            with Path(o["wordlist"] or ctx.wordlist).open("rb") as words:
                shutil.copyfileobj(words, out)
        cmd = [
            str(exe),
            "-u", "ROOT/FUZZ",
            "-w", f"{urls_file}:ROOT",
            "-w", f"{wordlist}:FUZZ",
            "-mode", "clusterbomb",
            "-mc", "200,204,301,302,307,308,401,403,405,500",
            "-ac", "-ach",  # auto-calibrate per host: filters soft-404 responses
            "-t", str(o["threads"]),
            "-timeout", "10",
            "-of", "json", "-o", str(ctx.workdir / "ffuf.json"),
            "-noninteractive",
        ]
        if o["rate"]:
            cmd += ["-rate", str(o["rate"])]
        if o["extensions"]:
            cmd += ["-e", o["extensions"]]
        cmd += ctx.header_args()
        return cmd

    def parse_progress(self, line: str):
        m = _PROGRESS_RE.search(line)
        if not m:
            return None
        done, total = int(m.group(1)), int(m.group(2))
        if total <= 0:
            return None
        rate = _RATE_RE.search(line)
        label = f"{done}/{total} requests" + (f" · {rate.group(1)} req/s" if rate else "")
        return int(done * 100 / total), label

    def parse_results(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        path = ctx.workdir / "ffuf.json"
        if not path.is_file():
            return result
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            return result
        rows = []
        for r in data.get("results") or []:
            url = str(r.get("url") or "")
            if url:
                p = urlsplit(url)
                rows.append((f"{p.scheme}://{p.netloc}", p.path or "/", r))
        nothing_there = _NothingThere(rows)
        for root, route, r in rows:
            if _MADE_UP_RE.search(route) or nothing_there.matches(root, route, r):
                continue
            url = str(r["url"])
            p = urlsplit(url)
            status = _number(r.get("status"))
            severity, why = "info", "Path discovered by content brute-forcing."
            for pattern, sev, reason in _SENSITIVE:
                if pattern.search(route):
                    # A sensitive file that is actually served is the real
                    # issue; a 401/403 only confirms it exists. An admin
                    # login prompt (401) is itself the reachable interface.
                    # A redirect proves nothing: many apps (WordPress, for
                    # one) redirect any unknown path to a canonical URL.
                    served = status in (200, 204) or (sev == "low" and status == 401)
                    if served:
                        severity = sev
                    elif 300 <= status < 400:
                        severity = "info"
                        reason += " (Redirected, so this does not confirm the path exists.)"
                    else:
                        severity = "low" if sev in ("high", "medium") else "info"
                    why = reason
                    break
            redirect = r.get("redirectlocation") or ""
            evidence = f"HTTP {status} · {r.get('length', 0)} bytes · {r.get('words', 0)} words"
            if redirect:
                evidence += f"\nRedirects to: {redirect}"
            result.findings.append(
                FindingData(
                    title=f"{route} [{status}]",
                    severity=severity,
                    target=p.hostname or ctx.host,
                    check_id=f"path:{p.scheme}://{p.netloc}{route}",
                    category="content",
                    description=why,
                    evidence=evidence,
                    matched_at=url,
                    severity_source="Elucetic path heuristic",
                )
            )
            result.assets.append(AssetData(f"{p.scheme}://{p.netloc}", "url", "ffuf"))
        return result
