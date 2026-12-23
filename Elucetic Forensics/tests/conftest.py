"""Test configuration: SQLite, Celery tasks inline, and a fake Volatility 3
that replays realistic JSON output for several scenarios."""

import os
import stat
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
TMP = Path(tempfile.mkdtemp(prefix="elucetic-platform-test-"))
INBOX = TMP / "inbox"
INBOX.mkdir()
EXTERNAL = TMP / "external"   # the external evidence folder (an external drive)
EXTERNAL.mkdir()
DISSECT_ARGS = TMP / "dissect-args.jsonl"
VOL = TMP / "vol"
VOL.write_text(f"#!{sys.executable}\n" + Path(__file__).with_name("fake_vol.py").read_text().split("\n", 1)[1])
VOL.chmod(VOL.stat().st_mode | stat.S_IEXEC)

HAYABUSA = TMP / "hayabusa"
HAYABUSA.write_text(f"#!{sys.executable}\n" + Path(__file__).with_name("fake_hayabusa.py").read_text().split("\n", 1)[1])
HAYABUSA.chmod(HAYABUSA.stat().st_mode | stat.S_IEXEC)
HB_RULES = TMP / "hb-rules"
(HB_RULES / "config").mkdir(parents=True)
(HB_RULES / ".elucetic-rules-version").write_text("abc1234\n")
HB_ARGS = TMP / "hayabusa-args.jsonl"

DISSECT = {}
for _tool in ("target-info", "target-query", "target-fs"):
    _p = TMP / "dissect" / _tool
    _p.parent.mkdir(exist_ok=True)
    _p.write_text(f"#!{sys.executable}\n" + Path(__file__).with_name("fake_dissect.py").read_text().split("\n", 1)[1])
    _p.chmod(_p.stat().st_mode | stat.S_IEXEC)
    DISSECT[_tool] = _p

os.environ.update(
    ELUCETIC_DISSECT_INFO=str(DISSECT["target-info"]),
    ELUCETIC_DISSECT_QUERY=str(DISSECT["target-query"]),
    ELUCETIC_DISSECT_FS=str(DISSECT["target-fs"]),
    FAKE_DISSECT_DATA=str(Path(__file__).with_name("data") / "dissect"),
    ELUCETIC_HAYABUSA_PATH=str(HAYABUSA),
    ELUCETIC_HAYABUSA_RULES_DIR=str(HB_RULES),
    FAKE_HAYABUSA_DATA=str(Path(__file__).with_name("data")),
    FAKE_HAYABUSA_ARGS=str(HB_ARGS),
    ELUCETIC_DATABASE_URL=os.environ.get("ELUCETIC_TEST_DATABASE_URL", f"sqlite:///{TMP / 'elucetic.db'}"),
    ELUCETIC_DATA_DIR=str(TMP / "data"),
    ELUCETIC_INBOX_DIR=str(INBOX),
    ELUCETIC_EXTERNAL_DIR=str(EXTERNAL),
    FAKE_DISSECT_ARGS=str(DISSECT_ARGS),
    ELUCETIC_EVIDENCE_DIR=str(TMP / "store"),
    ELUCETIC_VOL_PATH=str(VOL),
    ELUCETIC_VOL_CACHE_DIR=str(TMP / "volcache"),
    ELUCETIC_TASK_ALWAYS_EAGER="true",
    ELUCETIC_REDIS_URL="redis://127.0.0.1:1/0",
)
sys.path.insert(0, str(ROOT))


@pytest.fixture(scope="session")
def app_client():
    from fastapi.testclient import TestClient

    from elucetic.main import CSRF_TOKEN, app

    with TestClient(app, base_url="http://127.0.0.1:8770") as client:
        client.headers.update({"X-Elucetic-Token": CSRF_TOKEN})
        yield client


@pytest.fixture()
def inbox():
    return INBOX


@pytest.fixture()
def external():
    return EXTERNAL


CASE = {"title": "Suspected compromise of WS-07", "client": "Acme Ltd", "investigator": "H. Jager",
        "authorised_by": "J. Smith, CISO", "authority_basis": "employer_policy", "authority_ref": "IR-2026-14",
        "scope": "Workstation WS-07 and user account bob"}


@pytest.fixture()
def case(app_client):
    r = app_client.post("/api/cases", json=CASE)
    assert r.status_code == 201, r.text
    return r.json()


def put(inbox_dir: Path, name: str, data: bytes) -> str:
    p = inbox_dir / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return name


def memory_image(inbox_dir: Path, name: str, scenario: str) -> str:
    return put(inbox_dir, name, f"SCENARIO:{scenario}\n".encode() + os.urandom(4096))
