"""wafw00f: web application firewall detection.

Part of Kali's information-gathering set. It tells you whether a WAF or reverse
proxy sits in front of a site, and which one. That is context, not a weakness:
it explains why other tools may be blocked or rate-limited, and tells an
operator what they are testing through. Always informational."""

from __future__ import annotations

import json
import re
from pathlib import Path

from .base import Engine, EngineContext, EngineResult, EngineSkip, FindingData


class Wafw00fEngine(Engine):
    id = "wafw00f"
    name = "wafw00f"
    binary = "wafw00f"
    category = "Web fingerprinting"
    description = "Detects whether a web application firewall or reverse proxy sits in front of a site, and which one."
    homepage = "https://github.com/EnableSecurity/wafw00f"
    stage = 2
    needs_web = True
    version_args = ("--version",)
    signature = re.compile(r"wafw00f|WAFW00F", re.I)

    def extract_version(self, output: str) -> str:
        m = re.search(r"wafw00f.*?([0-9]+\.[0-9]+(?:\.[0-9]+)?)", output, re.I)
        return m.group(1) if m else "unknown"

    def build_command(self, ctx: EngineContext, exe: Path) -> list[str]:
        targets = ctx.web_targets(limit=20, by_path=True)
        if not targets:
            raise EngineSkip("no live web service to check")
        out = ctx.workdir / "wafw00f.json"
        return [str(exe), "-a", "-f", "json", "-o", str(out), *targets]

    def parse_results(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        path = ctx.workdir / "wafw00f.json"
        if not path.is_file():
            return result
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="replace") or "null")
        except json.JSONDecodeError:
            return result
        rows = data if isinstance(data, list) else [data] if isinstance(data, dict) else []
        for row in rows:
            if not isinstance(row, dict):
                continue
            url = str(row.get("url") or "").strip()
            detected = bool(row.get("detected"))
            firewall = str(row.get("firewall") or "").strip()
            maker = str(row.get("manufacturer") or "").strip()
            if detected and firewall and firewall.lower() not in ("none", "generic"):
                name = firewall + (f" ({maker})" if maker and maker.lower() not in firewall.lower() else "")
                result.findings.append(FindingData(
                    title=f"Web application firewall in front: {name}",
                    severity="info", target=ctx.host, check_id=f"wafw00f:{firewall.lower()}",
                    category="fingerprint",
                    description="A WAF or reverse proxy was detected. Other tools' results pass through it, "
                                "so blocks or rate-limiting may hide issues on the origin.",
                    evidence=f"{url}: {name}", matched_at=url or ctx.host, severity_source="Informational",
                ))
            else:
                result.findings.append(FindingData(
                    title="No web application firewall detected",
                    severity="info", target=ctx.host, check_id="wafw00f:none",
                    category="fingerprint",
                    description="wafw00f did not detect a WAF. The site may have none, or one that wafw00f "
                                "cannot fingerprint. It does not mean the site is unprotected.",
                    evidence=f"{url}: no WAF detected", matched_at=url or ctx.host, severity_source="Informational",
                ))
        return result
