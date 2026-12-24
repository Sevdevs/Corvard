"""Test configuration: SQLite instead of PostgreSQL, Celery tasks run inline,
and fake tool binaries that emit realistic output."""

import os
import shutil
import stat
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
TMP = Path(tempfile.mkdtemp(prefix="elucetic-test-"))
TOOLS = TMP / "tools"
TOOLS.mkdir()

os.environ.update(
    ELUCETIC_DATABASE_URL=os.environ.get("ELUCETIC_TEST_DATABASE_URL", f"sqlite:///{TMP / 'elucetic.db'}"),
    ELUCETIC_DATA_DIR=str(TMP / "data"),
    ELUCETIC_TOOLS_DIR=str(TOOLS),
    ELUCETIC_TASK_ALWAYS_EAGER="true",
    ELUCETIC_REDIS_URL="redis://127.0.0.1:1/0",
    FAKE_TOOL_LOG=str(TMP / "invocations.jsonl"),
)
sys.path.insert(0, str(ROOT))

FAKE = Path(__file__).with_name("fake_tool.py")
for name in ("nmap", "subfinder", "httpx", "nuclei", "ffuf",
             "dnsx", "katana", "sslyze", "gowitness", "msfconsole", "zap.sh",
             "whatweb", "nikto", "wafw00f"):
    dest = TOOLS / name
    shutil.copy(FAKE, dest)
    dest.write_text(f"#!{sys.executable}\n" + FAKE.read_text().split("\n", 1)[1])
    dest.chmod(dest.stat().st_mode | stat.S_IEXEC)


@pytest.fixture(scope="session")
def app_client():
    from fastapi.testclient import TestClient

    from elucetic.main import CSRF_TOKEN, app

    with TestClient(app, base_url="http://127.0.0.1:8765") as client:
        client.headers.update({"X-Elucetic-Token": CSRF_TOKEN})
        yield client


@pytest.fixture()
def engagement(app_client):
    r = app_client.post("/api/engagements", json={
        "client_name": "Test Client", "authorized_by": "Tester", "scope": ["target.test", "10.0.0.0/24"],
    })
    assert r.status_code == 201, r.text
    yield r.json()
    app_client.patch(f"/api/engagements/{r.json()['id']}", json={"active": False})


@pytest.fixture()
def invocations():
    path = Path(os.environ["FAKE_TOOL_LOG"])
    path.write_text("")
    return path
