import io

from elucetic import reporting

DATA = {
    "scan": {"target": "lab.test", "engines": ["httpx", "nuclei"], "status": "completed",
             "started_at": "2026-11-30T12:00:00+00:00", "finished_at": "2026-11-30T12:04:00+00:00"},
    "engagement": {"client_name": "ACME", "authorized_by": "Jane (CISO)", "scope": ["lab.test"],
                   "start_date": None, "end_date": None},
    "findings": [
        {"severity": "critical", "title": "RCE in widget", "target": "lab.test", "engine": "nuclei",
         "cve": "CVE-2026-1", "cvss": 9.8, "matched_at": "https://lab.test/x", "description": "bad",
         "evidence": "proof", "references": ["https://example.com/a"], "review_status": "open", "severity_source": "Nuclei"},
        {"severity": "low", "title": "User enum", "target": "lab.test", "engine": "nuclei",
         "matched_at": "https://lab.test/?author=1", "review_status": "open"},
        {"severity": "high", "title": "Old finding", "target": "lab.test", "engine": "nuclei",
         "review_status": "false_positive"},  # excluded from the body
    ],
    "assets": [{"value": "lab.test", "kind": "domain", "sources": ["httpx"], "in_scope": True}],
    "version": "2.0.0", "generated_at": "2026-11-30T12:05:00+00:00",
}


def test_counts_exclude_dismissed_and_order():
    c = reporting._counts(DATA["findings"])
    assert c == {"critical": 1, "high": 0, "medium": 0, "low": 1, "info": 0}  # false_positive dropped


def test_html_report_has_key_sections_and_escapes():
    html = reporting.build_html(DATA)
    assert "Security Assessment Report" in html
    assert "ACME" in html and "Jane (CISO)" in html
    assert "RCE in widget" in html and "CVE-2026-1" in html
    assert "Old finding" not in html  # dismissed finding kept out of the body
    assert "1 finding(s) marked as false positive or resolved are excluded" in html
    assert "<script>" not in reporting.build_html({**DATA, "scan": {**DATA["scan"], "target": "<script>x"}})


def test_summary_sentence_flags_urgent():
    assert "high or critical" in reporting._summary_sentence({"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0}, "x")
    assert "did not surface" in reporting._summary_sentence({s: 0 for s in reporting.SEVERITIES}, "x")


def test_docx_report_is_a_valid_openxml_document():
    blob = reporting.build_docx(DATA)
    assert blob[:2] == b"PK"  # docx is a zip
    from docx import Document

    doc = Document(io.BytesIO(blob))
    text = "\n".join(p.text for p in doc.paragraphs)
    assert "RCE in widget" in text


# ---- white-label branding ----------------------------------------------

def test_report_defaults_to_elucetic_branding():
    html = reporting.build_html(DATA)
    assert "Elucetic" in html                       # default company + generator credit
    assert "--brand:#5c38f0" in html             # default accent

def test_html_report_applies_white_label_branding():
    branded = {**DATA, "branding": {"company": "CoastIT Security", "accent": "#0a7f5b",
                                    "contact": "security@coastit.co.za"}}
    html = reporting.build_html(branded)
    assert "CoastIT Security" in html
    assert "--brand:#0a7f5b" in html             # accent applied, '#' stripped
    assert "security@coastit.co.za" in html
    assert "<title>CoastIT Security report —" in html

def test_branding_accent_and_company_fall_back_when_blank():
    b = reporting._branding({"branding": {"company": "  ", "accent": ""}})
    assert b["company"] == "Elucetic" and b["accent"] == "5c38f0"

def test_logo_embeds_in_html_and_survives_bad_path(tmp_path):
    # 1x1 PNG
    png = bytes.fromhex("89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4"
                        "890000000a49444154789c6360000002000154a24f5f0000000049454e44ae426082")
    logo = tmp_path / "logo.png"; logo.write_bytes(png)
    html = reporting.build_html({**DATA, "branding": {"company": "X", "logo_path": str(logo)}})
    assert 'class="logo"' in html and "data:image/png;base64," in html
    # A missing logo must not break the report — it falls back to the mark.
    html2 = reporting.build_html({**DATA, "branding": {"company": "X", "logo_path": "/no/such.png"}})
    assert 'class="mark"' in html2 and 'class="logo"' not in html2

def test_docx_report_carries_company_name():
    blob = reporting.build_docx({**DATA, "branding": {"company": "CoastIT Security"}})
    from docx import Document

    doc = Document(io.BytesIO(blob))
    text = "\n".join(p.text for p in doc.paragraphs)
    assert "CoastIT Security" in text
