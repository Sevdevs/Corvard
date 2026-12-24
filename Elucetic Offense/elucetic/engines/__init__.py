"""Engine registry. Adapters are instantiated per run (they may keep
per-run counters), so the registry holds classes, not instances."""

from __future__ import annotations

from .base import Engine
from .ffuf import FfufEngine
from .gowitness import GowitnessEngine
from .nikto import NiktoEngine
from .nmap import NmapEngine
from .projectdiscovery import (
    DnsxEngine,
    HttpxEngine,
    KatanaEngine,
    NucleiEngine,
    SubfinderEngine,
)
from .sslyze import SslyzeEngine
from .wafw00f import Wafw00fEngine
from .whatweb import WhatWebEngine

# Display / execution order. The scan runs in stages:
#   Stage 1 (parallel): subfinder, nmap, httpx  - discover hosts and live web.
#   Stage 2 (parallel): dnsx (resolve subdomains), katana (crawl live site),
#                       sslyze (TLS), whatweb + wafw00f (fingerprint the live
#                       web), gowitness (screenshots).
#   Stage 3 (parallel): nuclei, ffuf, nikto - test the live URLs katana found.
#
# The whatweb, wafw00f and nikto tools come from Kali's curated tool sets, so
# they are only available when Offense runs on the Kali-based image; the
# /engines endpoint reports each one as available only once its binary is found.
ENGINE_CLASSES: dict[str, type[Engine]] = {
    cls.id: cls
    for cls in (
        SubfinderEngine, NmapEngine, HttpxEngine,
        DnsxEngine, KatanaEngine, SslyzeEngine, WhatWebEngine, Wafw00fEngine, GowitnessEngine,
        NucleiEngine, FfufEngine, NiktoEngine,
    )
}


def get_engine(engine_id: str) -> Engine:
    return ENGINE_CLASSES[engine_id]()


def all_engines() -> list[Engine]:
    return [cls() for cls in ENGINE_CLASSES.values()]
