from fastapi.testclient import TestClient

from elucetic import __version__
from elucetic.main import app


def test_healthz_is_public_and_reports_version():
    with TestClient(app, base_url="http://127.0.0.1:8765") as c:
        r = c.get("/healthz")
    assert r.status_code == 200 and r.json() == {"ok": True, "version": __version__}


def test_healthz_still_refuses_foreign_hosts():
    with TestClient(app, base_url="http://evil.example") as c:
        assert c.get("/healthz").status_code == 403
