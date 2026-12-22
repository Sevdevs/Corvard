"""gowitness: screenshots of every live web page.

Screenshots make triage fast ("which of these is the admin panel?") and go
straight into reports. gowitness writes PNGs into the run's screenshot folder;
the report generator picks them up from there."""

from __future__ import annotations

import re
from pathlib import Path

from .base import AssetData, Engine, EngineContext, EngineResult, EngineSkip, FindingData


class GowitnessEngine(Engine):
    id = "gowitness"
    name = "gowitness"
    binary = "gowitness"
    category = "Screenshots"
    description = "Captures a screenshot of each live web service, for fast visual triage and for reports."
    homepage = "https://github.com/sensepost/gowitness/releases"
    stage = 2
    needs_web = True
    version_args = ("version",)
    signature = re.compile(r"gowitness|v?\d+\.\d+\.\d+", re.I)

    def shots_dir(self, ctx: EngineContext) -> Path:
        return ctx.workdir / "screenshots"

    def build_command(self, ctx: EngineContext, exe: Path) -> list[str]:
        urls = ctx.base_urls()
        if not urls:
            raise EngineSkip("No live web service to screenshot.")
        infile = ctx.workdir / "gowitness-urls.txt"
        infile.write_text("\n".join(urls) + "\n", encoding="utf-8")
        shots = self.shots_dir(ctx)
        shots.mkdir(parents=True, exist_ok=True)
        # gowitness v3: scan a file of URLs, write screenshots to a folder.
        return [
            str(exe), "scan", "file", "-f", str(infile),
            "--screenshot-path", str(shots), "--screenshot-format", "png",
            "--timeout", "15", "--write-none",
            *ctx.header_args("--chrome-header"),
        ]

    def parse_results(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        shots = self.shots_dir(ctx)
        pngs = sorted(p for p in shots.iterdir() if p.suffix.lower() in (".png", ".jpg", ".jpeg")) if shots.is_dir() else []
        if pngs:
            result.findings.append(FindingData(
                title=f"{len(pngs)} screenshot{'s' if len(pngs) != 1 else ''} captured",
                severity="info", target=ctx.host, check_id="screenshots", category="recon",
                description="Screenshots of the live web services. They are attached to the report's appendix.",
                evidence="\n".join(p.name for p in pngs[:200]),
                matched_at=ctx.host, severity_source="Informational",
            ))
        for u in ctx.base_urls():
            result.assets.append(AssetData(u, "url", "gowitness"))
        result.outputs["screenshot_dir"] = str(shots)
        return result
