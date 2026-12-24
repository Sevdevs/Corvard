"""WhatWeb: web technology fingerprinting.

Part of Kali's information-gathering set. It identifies the stack behind a live
web service — server, framework, CMS, libraries — in far more depth than httpx's
quick tech guess, and flags where a version number is given away. Findings are
informational: knowing what runs is the groundwork other engines build on, not
a weakness in itself."""

from __future__ import annotations

import json
import re
from pathlib import Path

from .base import AssetData, Engine, EngineContext, EngineResult, EngineSkip, FindingData

# Plugins that only describe the request, not the target, so they would add
# noise to a "technologies" list.
_NOT_TECH = {"Country", "IP", "HTTPServer", "Title", "RedirectLocation", "Via-Proxy"}

# Plugins whose presence is worth a line of its own, because each one is a
# version or detail the server did not need to reveal.
_DISCLOSURE = {
    "X-Powered-By": "The X-Powered-By header names the application framework and often its version.",
    "PoweredBy": "The page or a header names the software that produced it.",
    "X-AspNet-Version": "The X-AspNet-Version header reveals the exact ASP.NET version.",
    "Server": "The Server header reveals the web server and often its exact version.",
}


class WhatWebEngine(Engine):
    id = "whatweb"
    name = "WhatWeb"
    binary = "whatweb"
    category = "Web fingerprinting"
    description = "Identifies the web server, framework, CMS and libraries behind a live site, and version disclosure."
    homepage = "https://github.com/urbanadventurer/WhatWeb"
    stage = 2
    needs_web = True
    version_args = ("--version",)
    signature = re.compile(r"WhatWeb", re.I)

    def extract_version(self, output: str) -> str:
        m = re.search(r"WhatWeb version ([0-9.]+)", output, re.I)
        return m.group(1) if m else "unknown"

    def validate_options(self, options: dict) -> dict:
        try:
            aggression = int(options.get("aggression") or 1)
        except (TypeError, ValueError):
            aggression = 1
        # 1 = stealthy (one request), 3 = aggressive. Never 4 (intrusive): it
        # sends attack-like requests that belong to the exploit step, not recon.
        return {"aggression": aggression if aggression in (1, 3) else 1}

    def build_command(self, ctx: EngineContext, exe: Path) -> list[str]:
        o = self.validate_options(ctx.options)
        targets = ctx.web_targets(limit=50, by_path=True)
        if not targets:
            raise EngineSkip("no live web service to fingerprint")
        out = ctx.workdir / "whatweb.json"
        return [str(exe), "--quiet", "--no-errors", f"--aggression={o['aggression']}",
                "--max-threads=8", "--open-timeout=10", "--read-timeout=20",
                f"--log-json={out}", *targets]

    def _entries(self, path: Path) -> list[dict]:
        """WhatWeb's --log-json is a JSON array in current versions, but some
        builds write one object per line. Read either."""
        text = path.read_text(encoding="utf-8", errors="replace").strip()
        if not text:
            return []
        try:
            data = json.loads(text)
            return [d for d in data if isinstance(d, dict)] if isinstance(data, list) else [data]
        except json.JSONDecodeError:
            rows = []
            for line in text.splitlines():
                line = line.strip().rstrip(",")
                if line and line not in ("[", "]"):
                    try:
                        rows.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass
            return [r for r in rows if isinstance(r, dict)]

    @staticmethod
    def _versions(detail: dict) -> list[str]:
        out = []
        for v in detail.get("version") or []:
            v = str(v).strip()
            if v and v not in out:
                out.append(v)
        return out

    def parse_results(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        path = ctx.workdir / "whatweb.json"
        if not path.is_file():
            return result
        for entry in self._entries(path):
            target = str(entry.get("target") or "").strip()
            if not target:
                continue
            result.assets.append(AssetData(target, "url", "whatweb"))
            plugins = entry.get("plugins")
            if not isinstance(plugins, dict):
                continue
            tech: list[str] = []
            for name, detail in sorted(plugins.items()):
                if name in _NOT_TECH or not isinstance(detail, dict):
                    continue
                versions = self._versions(detail)
                tech.append(f"{name} {', '.join(versions)}".strip())
                if name in _DISCLOSURE and versions:
                    result.findings.append(FindingData(
                        title=f"Version disclosed: {name} ({', '.join(versions)})",
                        severity="info", target=ctx.host, check_id=f"whatweb:disclosure:{name}",
                        category="information disclosure", description=_DISCLOSURE[name],
                        evidence=f"{target}: {name} = {', '.join(versions)}", matched_at=target,
                        severity_source="Informational",
                    ))
            if tech:
                result.findings.append(FindingData(
                    title=f"Technologies detected ({len(tech)})",
                    severity="info", target=ctx.host, check_id=f"whatweb:tech:{target}",
                    category="fingerprint",
                    description="WhatWeb identified the software stack behind this web service.",
                    evidence=f"{target}\n" + "\n".join(f"  - {t}" for t in tech),
                    matched_at=target, severity_source="Informational",
                ))
        return result
