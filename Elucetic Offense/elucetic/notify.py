"""Outbound integrations: Slack, generic webhooks (Teams/custom), email, and
ticket trackers (Jira, Azure DevOps).

Design notes:
  * Everything that touches the network goes through ``_http_post`` or
    ``_smtp_send`` — two small functions tests monkeypatch, so the payload
    builders and the dispatch logic are exercised without real I/O.
  * Delivery never breaks a scan. Every send is wrapped; a failing webhook is
    logged to the audit trail and otherwise ignored.
  * Secrets (SMTP password, API tokens) come from settings (env/.env), are
    never stored in the database, and are never returned by the API.
  * A sink is "configured" only when its own fields are set, so an
    unconfigured integration is simply skipped.
"""

from __future__ import annotations

import base64
import json
import smtplib
import urllib.request
from email.mime.text import MIMEText

from sqlalchemy import select

from . import audit
from .config import Settings, get_settings
from .db import session_scope
from .models import AuditEvent, Finding, Scan

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


# ---- transport (monkeypatched in tests) ----------------------------------

def _http_post(url: str, payload: dict, headers: dict | None, timeout: float) -> int:
    data = json.dumps(payload).encode("utf-8")
    hdrs = {"Content-Type": "application/json"}
    hdrs.update(headers or {})
    req = urllib.request.Request(url, data=data, headers=hdrs, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (operator-configured URL)
        return resp.status


def _smtp_send(settings: Settings, recipients: list[str], subject: str, body: str) -> None:
    msg = MIMEText(body, "plain", "utf-8")
    msg["Subject"] = subject
    msg["From"] = settings.notify_email_from or settings.smtp_user
    msg["To"] = ", ".join(recipients)
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=settings.notify_timeout_seconds) as smtp:
        if settings.smtp_starttls:
            smtp.starttls()
        if settings.smtp_user:
            smtp.login(settings.smtp_user, settings.smtp_password)
        smtp.sendmail(msg["From"], recipients, msg.as_string())


# ---- pure helpers --------------------------------------------------------

def configured_integrations(settings: Settings | None = None) -> dict[str, bool]:
    s = settings or get_settings()
    return {
        "slack": bool(s.slack_webhook),
        "webhook": bool(s.webhook_url),
        "email": bool(s.smtp_host and s.notify_email_to),
        "jira": bool(s.jira_url and s.jira_token and s.jira_project),
        "ado": bool(s.ado_org_url and s.ado_project and s.ado_pat),
    }


def _at_or_above(severity: str, minimum: str) -> bool:
    return SEVERITY_ORDER.get(severity, 9) <= SEVERITY_ORDER.get(minimum, 1)


def scan_summary(scan: Scan, findings: list[Finding]) -> dict:
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for f in findings:
        if f.review_status in ("false_positive", "resolved"):
            continue
        counts[f.severity] = counts.get(f.severity, 0) + 1
    total = sum(counts.values())
    return {
        "scan_id": scan.id,
        "target": scan.target,
        "status": scan.status,
        "counts": counts,
        "total": total,
        "engines": list(scan.engines or []),
    }


def _summary_text(summary: dict) -> str:
    c = summary["counts"]
    parts = [f"{c.get(sev, 0)} {sev}" for sev in ("critical", "high", "medium", "low")
             if c.get(sev, 0)]
    headline = ", ".join(parts) if parts else "no findings at or above low"
    return (f"Elucetic scan of {summary['target']} {summary['status']} — "
            f"{summary['total']} finding(s): {headline}.")


def slack_payload(summary: dict) -> dict:
    return {"text": _summary_text(summary)}


def webhook_payload(summary: dict) -> dict:
    return {"event": "scan.finished", "summary": summary, "text": _summary_text(summary)}


# ---- dispatch ------------------------------------------------------------

def _record(action: str, decision: str, details: str) -> None:
    try:
        with session_scope() as s:
            audit.record(s, action, decision=decision, entity="integration", details=details[:500])
    except Exception:
        pass


def _send_webhook(url: str, payload: dict, settings: Settings, label: str,
                  headers: dict | None = None) -> bool:
    try:
        status = _http_post(url, payload, headers, settings.notify_timeout_seconds)
        ok = 200 <= int(status) < 300
        _record(f"notify {label}", "delivered" if ok else "failed", f"HTTP {status}")
        return ok
    except Exception as exc:
        _record(f"notify {label}", "failed", str(exc))
        return False


def dispatch_scan_complete(scan_id: str, settings: Settings | None = None) -> dict:
    """Notify every configured sink that a scan finished. Returns a per-sink
    result map. Never raises."""
    s = settings or get_settings()
    results: dict[str, bool | int] = {}
    allowed_status = {x.strip() for x in s.notify_on_status.split(",") if x.strip()}
    # Most installs have no sink configured; don't load and summarise every
    # finding of the scan just to send it nowhere. (configured_integrations
    # uses exactly the conditions each sink below is gated on.)
    if not any(configured_integrations(s).values()):
        return {"skipped": True, "reason": "no integrations configured"}

    with session_scope() as sess:
        scan = sess.get(Scan, scan_id)
        if scan is None:
            return {}
        status = scan.status
        findings = sess.query(Finding).filter(Finding.scan_id == scan_id).all()
        summary = scan_summary(scan, findings)
        # Detach what we need before the session closes.
        notable = [f for f in findings
                   if f.review_status not in ("false_positive", "resolved")
                   and _at_or_above(f.severity, s.notify_min_severity)]
        notable_detached = [
            {"id": f.id, "key": f.finding_key, "severity": f.severity, "title": f.title, "target": f.target,
             "matched_at": f.matched_at, "cve": f.cve, "description": f.description}
            for f in notable
        ]

    if status not in allowed_status:
        return {"skipped": True, "reason": f"status {status} not in notify_on_status"}

    if s.slack_webhook:
        results["slack"] = _send_webhook(s.slack_webhook, slack_payload(summary), s, "slack")
    if s.webhook_url:
        results["webhook"] = _send_webhook(s.webhook_url, webhook_payload(summary), s, "webhook")
    if s.smtp_host and s.notify_email_to:
        results["email"] = _send_email(s, summary)

    # Ticket trackers: one issue per notable finding.
    if notable_detached and s.jira_url and s.jira_token and s.jira_project:
        results["jira"] = _open_jira(s, notable_detached)
    if notable_detached and s.ado_org_url and s.ado_project and s.ado_pat:
        results["ado"] = _open_ado(s, notable_detached)

    return results


def _send_email(settings: Settings, summary: dict) -> bool:
    recipients = [x.strip() for x in settings.notify_email_to.split(",") if x.strip()]
    if not recipients:
        return False
    try:
        _smtp_send(settings, recipients,
                   subject=f"Elucetic: scan of {summary['target']} {summary['status']}",
                   body=_summary_text(summary))
        _record("notify email", "delivered", f"{len(recipients)} recipient(s)")
        return True
    except Exception as exc:
        _record("notify email", "failed", str(exc))
        return False


def _without_ticket(findings: list[dict], tracker: str) -> list[dict]:
    """The findings that don't have a ticket yet. A recurring scan reports the
    same open issue every time; it needs one ticket, not one per scan."""
    known: set[str] = set()
    keys = sorted({f["key"] for f in findings})
    with session_scope() as sess:
        for i in range(0, len(keys), 500):
            known.update(sess.scalars(select(AuditEvent.entity_id).where(
                AuditEvent.entity == "ticket", AuditEvent.action == f"{tracker} ticket opened",
                AuditEvent.entity_id.in_(keys[i:i + 500]))))
    out = []
    for f in findings:
        if f["key"] not in known:
            known.add(f["key"])
            out.append(f)
    return out


def _ticket_opened(tracker: str, f: dict) -> None:
    try:
        with session_scope() as sess:
            audit.record(sess, f"{tracker} ticket opened", decision="delivered", entity="ticket",
                         entity_id=f["key"], target=f["target"], details=f["title"][:500])
    except Exception:
        pass


def _open_jira(settings: Settings, findings: list[dict]) -> int:
    url = settings.jira_url.rstrip("/") + "/rest/api/2/issue"
    token = base64.b64encode(f"{settings.jira_user}:{settings.jira_token}".encode()).decode()
    headers = {"Authorization": f"Basic {token}"}
    opened = 0
    for f in _without_ticket(findings, "jira"):
        payload = {
            "fields": {
                "project": {"key": settings.jira_project},
                "summary": f"[{f['severity'].upper()}] {f['title']}"[:250],
                "description": (f"Target: {f['target']}\nLocation: {f['matched_at']}\n"
                                f"Severity: {f['severity']}\nCVE: {f['cve'] or '-'}\n\n"
                                f"{f['description']}")[:30000],
                "issuetype": {"name": "Bug"},
            }
        }
        if _send_webhook(url, payload, settings, "jira", headers):
            opened += 1
            _ticket_opened("jira", f)
    return opened


def _open_ado(settings: Settings, findings: list[dict]) -> int:
    base = settings.ado_org_url.rstrip("/")
    token = base64.b64encode(f":{settings.ado_pat}".encode()).decode()
    headers = {"Authorization": f"Basic {token}", "Content-Type": "application/json-patch+json"}
    opened = 0
    for f in _without_ticket(findings, "ado"):
        url = f"{base}/{settings.ado_project}/_apis/wit/workitems/$Bug?api-version=7.0"
        patch = [
            {"op": "add", "path": "/fields/System.Title",
             "value": f"[{f['severity'].upper()}] {f['title']}"[:250]},
            {"op": "add", "path": "/fields/System.Description",
             "value": (f"Target: {f['target']}<br>Location: {f['matched_at']}<br>"
                       f"Severity: {f['severity']}<br>CVE: {f['cve'] or '-'}")[:30000]},
        ]
        if _send_webhook(url, patch, settings, "ado", headers):
            opened += 1
            _ticket_opened("ado", f)
    return opened


def send_test(settings: Settings | None = None) -> dict:
    """Fire a harmless test message at every configured sink. Used by the
    'test integrations' endpoint so an operator can confirm wiring."""
    s = settings or get_settings()
    summary = {"scan_id": "test", "target": "example.test", "status": "completed",
               "counts": {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0},
               "total": 1, "engines": []}
    results: dict[str, bool] = {}
    if s.slack_webhook:
        results["slack"] = _send_webhook(s.slack_webhook, slack_payload(summary), s, "slack test")
    if s.webhook_url:
        results["webhook"] = _send_webhook(s.webhook_url, webhook_payload(summary), s, "webhook test")
    if s.smtp_host and s.notify_email_to:
        results["email"] = _send_email(s, summary)
    return results
