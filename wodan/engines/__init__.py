"""Engine registry. Adapters are instantiated per run (they may keep
per-run counters), so the registry holds classes, not instances."""

from __future__ import annotations

from .base import Engine
from .ffuf import FfufEngine
from .gowitness import GowitnessEngine
from .nmap import NmapEngine
from .projectdiscovery import (
    DnsxEngine,
    HttpxEngine,
    KatanaEngine,
    NucleiEngine,
    SubfinderEngine,
)
from .sslyze import SslyzeEngine

# Display / execution order. The scan runs in stages:
#   Stage 1 (parallel): subfinder, nmap, httpx  - discover hosts and live web.
#   Stage 2 (parallel): dnsx (resolve subdomains), katana (crawl live site),
#                       sslyze (TLS on https), gowitness (screenshots).
#   Stage 3 (parallel): nuclei, ffuf - test the live URLs katana found.
ENGINE_CLASSES: dict[str, type[Engine]] = {
    cls.id: cls
    for cls in (
        SubfinderEngine, NmapEngine, HttpxEngine,
        DnsxEngine, KatanaEngine, SslyzeEngine, GowitnessEngine,
        NucleiEngine, FfufEngine,
    )
}


def get_engine(engine_id: str) -> Engine:
    return ENGINE_CLASSES[engine_id]()


def all_engines() -> list[Engine]:
    return [cls() for cls in ENGINE_CLASSES.values()]
