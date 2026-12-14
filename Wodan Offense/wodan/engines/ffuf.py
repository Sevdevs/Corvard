"""ffuf: fast content discovery (hidden paths, admin panels, exposed files)."""

from __future__ import annotations

import json
import re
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
        wordlist = o["wordlist"] or str(ctx.wordlist)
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
        for r in data.get("results") or []:
            url = str(r.get("url") or "")
            if not url:
                continue
            status = int(r.get("status") or 0)
            p = urlsplit(url)
            route = p.path or "/"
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
                    severity_source="Wodan path heuristic",
                )
            )
            result.assets.append(AssetData(f"{p.scheme}://{p.netloc}", "url", "ffuf"))
        return result
