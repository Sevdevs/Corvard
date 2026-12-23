"""Report export: Word and PDF files, their content, and their custody record."""

import hashlib
import io
import re
import subprocess

import pytest

from tests.conftest import put
from tests.test_fraud import DATA
from tests.test_fraud import add as add_ledger
from tests.test_memory import analyse
from elucetic import reporting
from elucetic.db import session_scope
from elucetic.forensics.models import Finding

SECTIONS = ("Case and authority", "Summary", "Evidence inventory", "Findings", "Key events",
            "Methodology and tools", "Chain of custody", "Integrity")


@pytest.fixture()
def busy_case(app_client, case, inbox):
    """A case with memory, a ledger and an employee list analysed."""
    mem = analyse(app_client, case, inbox, "evil")
    add_ledger(app_client, case, inbox, DATA / "supplier-payments-2026.csv", "transactions")
    add_ledger(app_client, case, inbox, DATA / "employees.csv", "employees")
    return case, mem


def docx_text(data: bytes) -> str:
    from docx import Document

    d = Document(io.BytesIO(data))
    parts = [p.text for p in d.paragraphs]
    for t in d.tables:
        for row in t.rows:
            parts.extend(c.text for c in row.cells)
    for p in d.sections[0].footer.paragraphs:
        parts.append(p.text)
    return "\n".join(parts)


def pdf_text(data: bytes, tmp_path) -> str:
    p = tmp_path / "r.pdf"
    p.write_bytes(data)
    return subprocess.run(["pdftotext", "-layout", str(p), "-"], capture_output=True, text=True, check=True).stdout


def issued(app_client, case):
    return [c for c in app_client.get(f"/api/cases/{case['id']}/custody").json() if c["action"] == "report issued"]


def check_common(text, app_client, case, mem):
    for s in SECTIONS:
        assert s in text, s
    item = next(e for e in app_client.get(f"/api/cases/{case['id']}/evidence").json() if e["id"] == mem)
    assert item["sha256"] in text.replace("\n", "").replace(" ", "") or item["sha256"] in text
    assert "J. Smith, CISO" in text
    assert "Process hidden from the active process list" in text
    assert "Thabo Nkosi" in text, "fraud finding details are printed"
    assert "Volatility 3 2.28.2" in text and "transaction analysis" in text


def test_word_report(app_client, busy_case):
    case, mem = busy_case
    r = app_client.get(f"/api/cases/{case['id']}/report.docx")
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("application/vnd.openxmlformats-officedocument.wordprocessingml")
    assert r.headers["content-disposition"] == f'attachment; filename="{case["number"]} examination report.docx"'
    digest = hashlib.sha256(r.content).hexdigest()
    assert r.headers["x-report-sha256"] == digest
    text = docx_text(r.content)
    check_common(text, app_client, case, mem)
    assert re.search(r"entry #\d+ · [0-9a-f]{64}", text), "chain anchor printed"
    assert "PAGE" not in text.split("Forensic Examination Report · Page")[0], "footer uses page fields"
    m = re.search(r"entry #(\d+) · ([0-9a-f]{64})", text)
    assert app_client.post("/api/integrity/anchor", json={"seq": int(m.group(1)), "hash": m.group(2)}).json()["match"]
    rec = issued(app_client, case)
    assert rec and rec[-1]["details"].endswith(f"SHA-256 {digest}") and "· Word ·" in rec[-1]["details"]


def test_pdf_report(app_client, busy_case, tmp_path):
    case, mem = busy_case
    r = app_client.get(f"/api/cases/{case['id']}/report.pdf")
    assert r.status_code == 200, r.text
    assert r.headers["content-type"] == "application/pdf" and r.content[:5] == b"%PDF-"
    digest = hashlib.sha256(r.content).hexdigest()
    assert r.headers["x-report-sha256"] == digest
    text = pdf_text(r.content, tmp_path)
    check_common(text, app_client, case, mem)
    pages = int(re.search(r"Page 1 of (\d+)", text).group(1))
    assert pages >= 3 and f"Page {pages} of {pages}" in text
    assert f"{case['number']} · Forensic Examination Report" in text
    assert "Download PDF" not in text, "the browser toolbar is not part of the document"
    assert issued(app_client, case)[-1]["details"].endswith(f"SHA-256 {digest}")


def test_html_report_links_the_files(app_client, case):
    html = app_client.get(f"/api/cases/{case['id']}/report").text
    assert 'href="report.pdf"' in html and 'href="report.docx"' in html and "noprint" in html


def test_unknown_format(app_client, case):
    assert app_client.get(f"/api/cases/{case['id']}/report.exe").status_code == 404
    assert app_client.get("/api/cases/999999/report.pdf").status_code == 404


def test_hostile_evidence_text(app_client, case, inbox, tmp_path):
    """Text from evidence can hold control characters (Word refuses them) and
    markup (the PDF renderer must neither run nor fetch it)."""
    put(inbox, f"note-{case['id']}.txt", b"x")
    ev = app_client.post(f"/api/cases/{case['id']}/evidence", json={
        "inbox_path": f"note-{case['id']}.txt", "label": "note", "kind": "file"}).json()["id"]
    title = 'Evil \x07bell\x1f <img src="file:///etc/passwd"> <link rel=stylesheet href="http://198.51.100.9/x.css">'
    with session_scope() as s:
        s.add(Finding(case_id=case["id"], evidence_id=ev, severity="high", source="memory", rule="test:hostile", tier="P2", score=80, title=title,
                      description="cmd \x1b[31m red", reasons=["tab\there", "esc\x1b"], details={"cmdline": "a\x0bb"}))
    d = app_client.get(f"/api/cases/{case['id']}/report.docx")
    assert d.status_code == 200, d.text
    t = docx_text(d.content)
    assert "Evil \N{REPLACEMENT CHARACTER}bell\N{REPLACEMENT CHARACTER} <img src=" in t
    p = app_client.get(f"/api/cases/{case['id']}/report.pdf")
    assert p.status_code == 200, p.text
    assert '<img src="file:///etc/passwd">' in pdf_text(p.content, tmp_path).replace("\n", " ")
    with pytest.raises(ValueError):
        reporting._no_fetch("file:///etc/passwd")


def test_empty_case_exports(app_client, case, tmp_path):
    for fmt in ("docx", "pdf"):
        r = app_client.get(f"/api/cases/{case['id']}/report.{fmt}")
        assert r.status_code == 200, r.text
    assert "No evidence registered." in docx_text(app_client.get(f"/api/cases/{case['id']}/report.docx").content)
