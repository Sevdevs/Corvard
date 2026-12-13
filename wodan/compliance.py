"""Compliance mapping for findings.

Each finding is mapped — at read time, from the fields it already has, so there
is no schema change and nothing to migrate — to:

  * its OWASP Top 10 (2021) category,
  * the relevant CWE identifier(s),
  * the applicable ISO/IEC 27001:2022 Annex A control(s), and
  * a POPIA view: whether the issue puts personal information at risk under
    Condition 7 (Security Safeguards, s19), which requires a responsible party
    to secure the integrity and confidentiality of personal information.

The mapping is rule-based over the finding's title, category, description,
location and CVE. It is deliberately conservative: a finding that doesn't match
a rule (and carries no CVE) is left unmapped rather than guessed at. This is an
aid to triage and reporting, not a substitute for an assessor's judgement.
"""
from __future__ import annotations

import re

OWASP = {
    "A01": "Broken Access Control",
    "A02": "Cryptographic Failures",
    "A03": "Injection",
    "A04": "Insecure Design",
    "A05": "Security Misconfiguration",
    "A06": "Vulnerable and Outdated Components",
    "A07": "Identification and Authentication Failures",
    "A08": "Software and Data Integrity Failures",
    "A09": "Security Logging and Monitoring Failures",
    "A10": "Server-Side Request Forgery (SSRF)",
}

# ISO/IEC 27001:2022 Annex A controls referenced by the rules below.
ISO = {
    "A.5.15": "Access control",
    "A.5.17": "Authentication information",
    "A.8.3": "Information access restriction",
    "A.8.5": "Secure authentication",
    "A.8.8": "Management of technical vulnerabilities",
    "A.8.9": "Configuration management",
    "A.8.20": "Networks security",
    "A.8.24": "Use of cryptography",
    "A.8.26": "Application security requirements",
    "A.8.28": "Secure coding",
}

# POPIA (Protection of Personal Information Act, South Africa).
POPIA_C7 = "Condition 7 — Security Safeguards (s19)"


def _iso(*ids: str) -> list[dict]:
    return [{"id": i, "name": ISO[i]} for i in ids]


# Ordered, specific-first. Each rule: (pattern, owasp_id, cwe, iso, popia_note).
# popia_note None means the issue does not, on its own, put personal
# information at risk; a string flags POPIA Condition 7 with that rationale.
RULES: list[tuple[re.Pattern, str, list[str], list[dict], str | None]] = [
    (re.compile(r"heartbleed|cve-2014-0160", re.I), "A02", ["CWE-125", "CWE-200"], _iso("A.8.24"),
     "Heartbleed leaks server memory, which can include personal information and credentials."),
    (re.compile(r"sql\s*injection|sqli\b", re.I), "A03", ["CWE-89"], _iso("A.8.28", "A.8.26"),
     "SQL injection can read or alter personal information held in the database."),
    (re.compile(r"command injection|\brce\b|remote code execution|os command|code injection", re.I),
     "A03", ["CWE-78", "CWE-94"], _iso("A.8.28"),
     "Code or command execution can read and exfiltrate stored personal information."),
    (re.compile(r"cross[- ]?site scripting|\bxss\b", re.I), "A03", ["CWE-79"], _iso("A.8.28"),
     "Cross-site scripting can hijack sessions and expose users' personal information."),
    (re.compile(r"server[- ]?side request forgery|\bssrf\b", re.I), "A10", ["CWE-918"], _iso("A.8.26"),
     "SSRF can reach internal systems and data stores holding personal information."),
    (re.compile(r"path traversal|directory traversal|local file inclusion|\blfi\b", re.I),
     "A01", ["CWE-22"], _iso("A.8.3", "A.5.15"),
     "Path traversal can read files containing personal information."),
    (re.compile(r"directory listing|directory index|index of /|open directory", re.I),
     "A05", ["CWE-548"], _iso("A.8.9"),
     "An open directory listing can expose files that contain personal information."),
    (re.compile(r"\.env\b|\.git\b|backup file|phpinfo|exposed (setup|config|install)|setup page|"
                r"sensitive (file|config)|config(uration)? (file|exposure)|database dump|\.sql\b", re.I),
     "A05", ["CWE-200", "CWE-538"], _iso("A.8.9"),
     "Exposed configuration, backup or setup files can leak credentials and personal information."),
    (re.compile(r"default (credential|password|login|account)|weak password|admin:admin", re.I),
     "A07", ["CWE-1392", "CWE-521"], _iso("A.5.17", "A.8.5"),
     "Default or weak credentials allow unauthorised access to personal information."),
    (re.compile(r"authentication bypass|unauthenticated access|missing authentication|no authentication|"
                r"improper authentication", re.I),
     "A07", ["CWE-287", "CWE-306"], _iso("A.5.17", "A.8.5"),
     "Unauthenticated access exposes functions and data that may include personal information."),
    (re.compile(r"ccs injection|cve-2014-0224|poodle|\bbeast\b|\bfreak\b|logjam|\brc4\b|weak (cipher|"
                r"encryption|crypto|protocol)|sslv2|sslv3|ssl 2|ssl 3|tls 1\.0|tls 1\.1|"
                r"self[- ]?signed|expired cert|deprecated (tls|ssl)|insecure (cipher|tls|ssl)", re.I),
     "A02", ["CWE-327", "CWE-326"], _iso("A.8.24"),
     "Weak transport encryption can expose personal information while it is in transit."),
    (re.compile(r"security header|content[- ]?security[- ]?policy|\bcsp\b|\bhsts\b|strict[- ]?transport|"
                r"x[- ]?frame[- ]?options|clickjack|cookie.*(secure|httponly|samesite)|missing header", re.I),
     "A05", ["CWE-693"], _iso("A.8.9", "A.8.26"), None),
    (re.compile(r"information disclosure|info disclosure|version disclosure|server banner|"
                r"software version|technology detected|fingerprint", re.I),
     "A05", ["CWE-200"], _iso("A.8.9"), None),
]

# A finding that matches no rule but carries a CVE is a vulnerable component.
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


def classify(finding: dict) -> dict:
    text = " ".join(str(finding.get(k) or "") for k in ("title", "category", "description", "matched_at"))
    for pattern, owasp_id, cwe, iso, popia_note in RULES:
        if pattern.search(text):
            return {
                "owasp": {"id": owasp_id, "name": OWASP[owasp_id]},
                "cwe": list(cwe),
                "iso27001": iso,
                "popia": {"condition": POPIA_C7, "note": popia_note} if popia_note else None,
                "mapped": True,
            }
    if CVE_RE.search(finding.get("cve") or "") or CVE_RE.search(text):
        return {
            "owasp": {"id": "A06", "name": OWASP["A06"]},
            "cwe": ["CWE-1395"],
            "iso27001": _iso("A.8.8"),
            "popia": None,
            "mapped": True,
        }
    return {"owasp": None, "cwe": [], "iso27001": [], "popia": None, "mapped": False}


def attach(findings: list[dict]) -> list[dict]:
    """Add a ``compliance`` entry to each finding dict. Pure — no DB access."""
    for f in findings:
        f["compliance"] = classify(f)
    return findings


def summary(findings: list[dict]) -> dict:
    """Aggregate compliance view over a set of finding dicts (each already
    carrying ``compliance``, or classified on the fly)."""
    owasp: dict[str, int] = {}
    iso: dict[str, int] = {}
    popia = 0
    mapped = 0
    for f in findings:
        c = f.get("compliance") or classify(f)
        if not c["mapped"]:
            continue
        mapped += 1
        if c["owasp"]:
            owasp[c["owasp"]["id"]] = owasp.get(c["owasp"]["id"], 0) + 1
        for ctrl in c["iso27001"]:
            iso[ctrl["id"]] = iso.get(ctrl["id"], 0) + 1
        if c["popia"]:
            popia += 1
    owasp_out = [{"id": k, "name": OWASP[k], "count": v}
                 for k, v in sorted(owasp.items(), key=lambda kv: (-kv[1], kv[0]))]
    iso_out = [{"id": k, "name": ISO[k], "count": v}
               for k, v in sorted(iso.items(), key=lambda kv: (-kv[1], kv[0]))]
    return {"mapped": mapped, "popia": popia, "owasp": owasp_out, "iso27001": iso_out}
