"""Nikto: web server scanner.

Part of Kali's vulnerability set. It checks a web server for thousands of known
problems — dangerous files, outdated server software, revealing or missing
headers, default content. Nikto does not rate severity, so Elucetic keeps every
finding modest by default and raises only the few whose wording clearly points
to something exploitable; the real ranking still comes from CVE intelligence on
the findings that carry a CVE."""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from .base import Engine, EngineContext, EngineResult, EngineSkip, FindingData

# Wording that marks a finding as more than informational. Checked in order;
# the first match wins. Everything else stays "low" (a real but minor finding)
# or "info" for pure notes (see _is_note).
_SEVERITY_HINTS = [
    ("medium", re.compile(r"(sql\s*injection|sqli|injection|directory traversal|path traversal|"
                          r"remote file|remote code|\brce\b|command execution|command injection|"
                          r"\bxss\b|cross.?site scripting|default (account|credential|password)|"
                          r"shell access|web shell|reverse shell|\blfi\b|\brfi\b|deserial|"
                          r"arbitrary file)", re.I)),
]
# Findings that are just observations, not weaknesses, stay informational.
_NOTE = re.compile(r"\b(retrieved|header|cookie|allowed http methods|"
                   r"appears to be|identified|banner|uncommon)\b", re.I)


class NiktoEngine(Engine):
    id = "nikto"
    name = "Nikto"
    binary = "nikto"
    category = "Web server scanning"
    description = "Scans a web server for known dangerous files, outdated software and revealing configuration."
    homepage = "https://github.com/sullo/nikto"
    stage = 3
    needs_web = True
    version_args = ("-Version",)
    signature = re.compile(r"Nikto", re.I)

    def extract_version(self, output: str) -> str:
        m = re.search(r"Nikto .*?([0-9]+\.[0-9]+(?:\.[0-9]+)?)", output, re.I | re.S)
        return m.group(1) if m else "unknown"

    def validate_options(self, options: dict) -> dict:
        try:
            maxtime = int(options.get("max_minutes") or 15)
        except (TypeError, ValueError):
            maxtime = 15
        return {"max_minutes": max(1, min(120, maxtime))}

    def build_command(self, ctx: EngineContext, exe: Path) -> list[str]:
        o = self.validate_options(ctx.options)
        roots = ctx.base_urls()
        if not roots:
            raise EngineSkip("no live web service to scan")
        # Nikto scans one host at a time; take the first live root (https first,
        # because base_urls lists it first).
        target = roots[0]
        out = ctx.workdir / "nikto.json"
        cmd = [str(exe), "-host", target, "-Format", "json", "-output", str(out),
               "-nointeractive", "-ask", "no", "-maxtime", f"{o['max_minutes']}m", "-timeout", "10"]
        if urlsplit(target).scheme == "https":
            cmd.append("-ssl")
        for h in ctx.auth_headers:  # authenticated scan: send each header
            cmd += ["-H", h]
        return cmd

    def _severity(self, msg: str) -> str:
        for sev, pattern in _SEVERITY_HINTS:
            if pattern.search(msg):
                return sev
        return "info" if _NOTE.search(msg) else "low"

    def _vulns(self, path: Path) -> list[dict]:
        """Nikto's JSON shape varies by version: sometimes a single host dict,
        sometimes a list of them. Pull the vulnerability lists out of either."""
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="replace") or "null")
        except json.JSONDecodeError:
            return []
        hosts = data if isinstance(data, list) else [data] if isinstance(data, dict) else []
        vulns: list[dict] = []
        for host in hosts:
            if isinstance(host, dict) and isinstance(host.get("vulnerabilities"), list):
                vulns += [v for v in host["vulnerabilities"] if isinstance(v, dict)]
        return vulns

    def parse_results(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        path = ctx.workdir / "nikto.json"
        if not path.is_file():
            return result
        for v in self._vulns(path):
            msg = str(v.get("msg") or v.get("description") or "").strip()
            if not msg:
                continue
            check = str(v.get("id") or v.get("OSVDB") or v.get("osvdb") or "nikto").strip()
            url = str(v.get("url") or "").strip()
            method = str(v.get("method") or "GET").strip()
            refs = v.get("references")
            references = [refs] if isinstance(refs, str) and refs else (refs or []) if isinstance(refs, list) else []
            cve = ""
            m = re.search(r"CVE-\d{4}-\d{4,7}", msg + " " + " ".join(str(r) for r in references), re.I)
            if m:
                cve = m.group(0).upper()
            result.findings.append(FindingData(
                title=msg[:140], severity=self._severity(msg), target=ctx.host,
                check_id=f"nikto:{check}", category="web server",
                description=msg, evidence=f"{method} {url}".strip(), matched_at=url or ctx.host,
                cve=cve, references=[r for r in references if isinstance(r, str)][:5],
                severity_source="Nikto (Elucetic heuristic)",
            ))
        return result

    def produced_valid_output(self, ctx: EngineContext) -> bool:
        # Nikto exits non-zero in ordinary situations (a redirect, a slow host).
        # A written JSON file means the scan ran, so a clean server's empty
        # result is not reported as a failure.
        return (ctx.workdir / "nikto.json").is_file()
