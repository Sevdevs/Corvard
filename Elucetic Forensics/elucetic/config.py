"""Runtime configuration, read from environment variables (prefix ELUCETIC_)
or a .env file next to the code."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ELUCETIC_", env_file=str(ROOT / ".env"), extra="ignore")

    database_url: str = "postgresql+psycopg://elucetic:elucetic@127.0.0.1:5434/elucetic"
    redis_url: str = "redis://127.0.0.1:6381/0"

    # Local tool: never listens publicly. 8770 so it can run beside Elucetic 2.x.
    host: str = "127.0.0.1"
    port: int = 8770

    data_dir: Path = ROOT / "data"
    # Where investigators drop acquired evidence. Mounted read-only in the
    # container, so originals can never be modified by Elucetic.
    inbox_dir: Path = ROOT / "evidence-inbox"
    # Elucetic's verified working copies, one folder per case.
    evidence_dir: Path = ROOT / "evidence-store"
    # Optional second read-only evidence folder, usually on an external drive
    # holding images too large to copy (set ELUCETIC_EXTERNAL_EVIDENCE for Docker).
    # Evidence from here is always analysed in place.
    external_dir: Path = ROOT / "evidence-external"
    # Leave at least this much free in the evidence store; larger evidence is
    # analysed in place instead of copied.
    store_reserve_bytes: int = 20 * 1024**3
    # Free space on the host drive holding Docker's virtual disk, measured by
    # Elucetic.exe when it started the app (0 = unknown). Docker's own figure is
    # the virtual disk's maximum size, not what the host drive can still hold.
    host_free_bytes: int = 0
    host_free_at: int = 0  # when that was measured (Unix time)

    # Volatility 3. The cache holds downloaded symbol tables between runs.
    vol_path: str = "vol"
    vol_cache_dir: Path = ROOT / "data" / "volatility-cache"
    vol_offline: bool = False
    plugin_timeout_seconds: int = 3600

    # Hayabusa (event-log threat hunting, Sigma + Hayabusa rules).
    hayabusa_path: str = "hayabusa"
    hayabusa_rules_dir: Path = Path("/opt/hayabusa/rules")
    hayabusa_timeout_seconds: int = 3600
    # Informational events kept per evidence item (alerts are always kept in full).
    logs_info_cap: int = 20000
    # Largest total of .evtx files Elucetic will unpack from one zip.
    logs_max_extract_bytes: int = 50 * 1024**3

    # Dissect (disk images, triage collections): its command-line tools.
    dissect_query: str = "target-query"
    dissect_info: str = "target-info"
    dissect_fs: str = "target-fs"
    dissect_timeout_seconds: int = 7200

    # HMAC key for the custody chain. If unset, generated once into
    # data_dir/evidence.key. Back it up: without it the chain cannot be verified.
    evidence_key: str = ""

    task_always_eager: bool = False

    @property
    def runs_dir(self) -> Path:
        return self.data_dir / "runs"

    @property
    def keys_dir(self) -> Path:
        """Decryption keys (BitLocker), one keychain file per evidence item.
        Never copied into the database, reports or the custody log."""
        return self.data_dir / "keys"


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    for d in (s.data_dir, s.runs_dir, s.evidence_dir, s.vol_cache_dir):
        d.mkdir(parents=True, exist_ok=True)
    return s
