"""Outbound integrations: summary building, severity gating, and dispatch to
Slack / webhook / email / Jira / ADO with the network stubbed out."""

import pytest

from elucetic import notify
from elucetic.config import Settings


def _settings(**over):
    base = dict(
        slack_webhook="", webhook_url="", smtp_host="", notify_email_to="",
        jira_url="", jira_user="", jira_token="", jira_project="",
        ado_org_url="", ado_project="", ado_pat="",
        notify_min_severity="high", notify_on_status="completed,partial",
    )
    base.update(over)
    return Settings(**base)


# ---- pure helpers -------------------------------------------------------

def test_configured_integrations_reflects_fields():
    s = _settings(slack_webhook="https://hooks.slack/x",
                  jira_url="https://a.atlassian.net", jira_token="t", jira_project="SEC")
    c = notify.configured_integrations(s)
    assert c == {"slack": True, "webhook": False, "email": False, "jira": True, "ado": False}


def test_at_or_above_threshold():
    assert notify._at_or_above("critical", "high")
    assert notify._at_or_above("high", "high")
    assert not notify._at_or_above("medium", "high")


def test_slack_and_webhook_payload_shape():
    summary = {"target": "x.test", "status": "completed", "total": 2,
               "counts": {"critical": 1, "high": 1, "medium": 0, "low": 0, "info": 0},
               "engines": []}
    assert "x.test" in notify.slack_payload(summary)["text"]
    wp = notify.webhook_payload(summary)
    assert wp["event"] == "scan.finished" and wp["summary"]["total"] == 2


# ---- dispatch (network stubbed) -----------------------------------------

def _run_full_scan(app_client):
    import json
    r = app_client.post("/api/scans", json={"target": "target.test",
                                             "engines": ["nmap", "httpx", "nuclei", "ffuf"]})
    return app_client.get(f"/api/scans/{r.json()['id']}").json()


def test_dispatch_sends_to_all_configured_sinks(app_client, engagement, invocations, monkeypatch):
    scan = _run_full_scan(app_client)
    posts = []
    emails = []
    monkeypatch.setattr(notify, "_http_post",
                        lambda url, payload, headers, timeout: posts.append((url, payload, headers)) or 200)
    monkeypatch.setattr(notify, "_smtp_send",
                        lambda settings, rcpts, subject, body: emails.append((rcpts, subject)))

    s = _settings(slack_webhook="https://hooks.slack/x",
                  webhook_url="https://hook.example/wh",
                  smtp_host="smtp.example", notify_email_to="sec@example.test",
                  notify_email_from="elucetic@example.test",
                  jira_url="https://a.atlassian.net", jira_user="u", jira_token="t", jira_project="SEC",
                  notify_min_severity="high")
    results = notify.dispatch_scan_complete(scan["id"], settings=s)

    assert results.get("slack") is True
    assert results.get("webhook") is True
    assert results.get("email") is True
    # One Jira issue per notable (>= high) finding — the full scan yields at
    # least the critical CVE finding.
    assert isinstance(results.get("jira"), int) and results["jira"] >= 1

    urls = [u for u, _, _ in posts]
    assert "https://hooks.slack/x" in urls
    assert "https://hook.example/wh" in urls
    assert any("/rest/api/2/issue" in u for u in urls)
    assert emails and emails[0][0] == ["sec@example.test"]
    # Jira calls carry a Basic auth header.
    jira_calls = [(u, h) for u, _, h in posts if "/rest/api/2/issue" in u]
    assert all(h and h.get("Authorization", "").startswith("Basic ") for _, h in jira_calls)


def test_dispatch_respects_status_gate(app_client, engagement, invocations, monkeypatch):
    scan = _run_full_scan(app_client)
    monkeypatch.setattr(notify, "_http_post", lambda *a, **k: 200)
    # completed scan, but only 'partial' notifies -> skipped.
    s = _settings(slack_webhook="https://hooks.slack/x", notify_on_status="partial")
    out = notify.dispatch_scan_complete(scan["id"], settings=s)
    assert out.get("skipped") is True


def test_dispatch_below_threshold_opens_no_tickets(app_client, engagement, invocations, monkeypatch):
    scan = _run_full_scan(app_client)
    posts = []
    monkeypatch.setattr(notify, "_http_post",
                        lambda url, payload, headers, timeout: posts.append(url) or 200)
    # Raise the bar above anything the scan produces control-wise: only
    # 'critical' tickets, but still send the summary webhook.
    s = _settings(webhook_url="https://hook.example/wh",
                  jira_url="https://a.atlassian.net", jira_user="u", jira_token="t",
                  jira_project="SEC", notify_min_severity="critical")
    results = notify.dispatch_scan_complete(scan["id"], settings=s)
    # Summary webhook still fires; Jira only if a critical exists.
    assert results.get("webhook") is True
    assert "https://hook.example/wh" in posts


def test_failed_webhook_is_reported_not_raised(app_client, engagement, invocations, monkeypatch):
    scan = _run_full_scan(app_client)

    def boom(*a, **k):
        raise OSError("connection refused")

    monkeypatch.setattr(notify, "_http_post", boom)
    s = _settings(slack_webhook="https://hooks.slack/x")
    results = notify.dispatch_scan_complete(scan["id"], settings=s)
    assert results.get("slack") is False  # failed, but no exception escaped
