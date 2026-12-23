"""Runtime configuration, read from environment variables (prefix ELUCETIC_)
or a .env file in the release folder."""

from __future__ import annotations

import datetime as dt
from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="ELUCETIC_", env_file=str(ROOT / ".env"), extra="ignore"
    )

    # Storage and queue. Defaults match docker-compose.yml.
    database_url: str = "postgresql+psycopg://elucetic:elucetic@127.0.0.1:5433/elucetic"
    redis_url: str = "redis://127.0.0.1:6380/0"

    # Network exposure. Elucetic is a local tool and must never listen publicly.
    host: str = "127.0.0.1"
    port: int = 8765

    data_dir: Path = ROOT / "data"
    tools_dir: Path = ROOT / "tools"
    wordlist: Path = ROOT / "wordlists" / "common.txt"

    # Report branding (white-label). Defaults keep Elucetic's own identity; set
    # these to put a consultancy's name and logo on client reports.
    report_company: str = "Elucetic"
    report_logo: Path | None = None      # image file embedded at the top of reports
    report_accent: str = "5c38f0"        # accent colour, hex without '#'
    report_contact: str = ""             # optional contact line in the footer

    # How many scans a worker runs at once, and the hard ceiling on one
    # engine's wall-clock run time.
    max_concurrent_scans: int = 2
    engine_timeout_seconds: int = 3600

    # Horizontal scaling. A scan whose worker has not reported progress for
    # this long is treated as orphaned and reclaimed (marked interrupted) by
    # the reaper, so a crashed worker never leaves a scan stuck "running".
    scan_stale_seconds: int = 300
    # Per-client fairness: cap active (queued + running) scans per engagement
    # so one client can't monopolise the queue. 0 means no per-client cap.
    max_active_scans_per_client: int = 0

    # Integrations / notifications. Each is off until its field is set. A scan
    # that finishes dispatches a summary to every configured sink; a ticket
    # tracker opens one issue per finding at or above notify_min_severity.
    # Secrets live here (env/.env), never in the database and never echoed by
    # the API.
    notify_min_severity: str = "high"    # critical|high|medium|low|info
    notify_on_status: str = "completed,partial"  # which terminal states notify

    slack_webhook: str = ""              # Slack incoming-webhook URL
    webhook_url: str = ""                # generic JSON webhook (Teams, custom)

    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_starttls: bool = True
    notify_email_from: str = ""
    notify_email_to: str = ""            # comma-separated recipients

    jira_url: str = ""                   # e.g. https://acme.atlassian.net
    jira_user: str = ""                  # account email
    jira_token: str = ""                 # API token
    jira_project: str = ""               # project key, e.g. SEC

    ado_org_url: str = ""                # e.g. https://dev.azure.com/acme
    ado_project: str = ""
    ado_pat: str = ""                    # personal access token

    notify_timeout_seconds: int = 15

    # Exploitability intelligence. CISA's Known Exploited Vulnerabilities
    # catalog and FIRST's EPSS scores, cached in the database so priorities
    # still work offline. Point the URLs at an internal mirror on an
    # air-gapped network, or set intel_enabled=false to never fetch.
    intel_enabled: bool = True
    kev_url: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    epss_url: str = "https://api.first.org/data/v1/epss"
    intel_max_age_hours: int = 24
    intel_timeout_seconds: int = 30

    # Tamper-evident audit chain. HMAC key for sealing the audit log; if unset,
    # a random key is generated once in data_dir/evidence.key. The key lives
    # outside the database, so someone with only database access cannot
    # rewrite history without it being detectable. Back the key up.
    evidence_key: str = ""

    # Minutes this PC's clock is ahead of UTC. Containers run in UTC, so
    # Elucetic.exe passes this in: an engagement's first and last day, and the
    # times in reports, follow the calendar of the person using Elucetic.
    # Unset: whatever time zone the process itself runs in.
    utc_offset_minutes: int | None = None

    # Run Celery tasks inline in the API process. Only for tests/dev.
    task_always_eager: bool = False

    @property
    def runs_dir(self) -> Path:
        return self.data_dir / "runs"


def local_zone() -> dt.tzinfo:
    """The time zone of the person using Elucetic (see utc_offset_minutes)."""
    minutes = get_settings().utc_offset_minutes
    if minutes is not None and -16 * 60 <= minutes <= 16 * 60:
        return dt.timezone(dt.timedelta(minutes=minutes))
    return dt.datetime.now().astimezone().tzinfo or dt.timezone.utc


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    s.data_dir.mkdir(parents=True, exist_ok=True)
    s.runs_dir.mkdir(parents=True, exist_ok=True)
    return s
