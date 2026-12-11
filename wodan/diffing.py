"""Scan-to-scan diffing.

Compares the findings of one scan against an earlier scan of the same target so
a re-test can report what is new, what has been fixed, and what is still open.

Findings are matched by ``fingerprint`` (target + engine + check + location +
title) — the same identity the orchestrator uses to deduplicate within a scan —
so "the same concrete finding" lines up across runs. This module is pure: it
takes plain finding dicts and returns plain dicts, so it is tested without a
database.
"""

from __future__ import annotations

SEVERITIES = ("critical", "high", "medium", "low", "info")
# Dismissed findings are not real exposure, so they never count as "fixed" and
# are not carried into the still-open set.
_DISMISSED = {"false_positive", "resolved"}


def _counts(findings: list[dict]) -> dict[str, int]:
    c = {s: 0 for s in SEVERITIES}
    for f in findings:
        sev = f.get("severity", "info")
        c[sev] = c.get(sev, 0) + 1
    return c


def _by_severity(findings: list[dict]) -> list[dict]:
    order = {s: i for i, s in enumerate(SEVERITIES)}
    return sorted(findings, key=lambda f: (order.get(f.get("severity"), 9), f.get("title", "")))


def diff_findings(current: list[dict], previous: list[dict]) -> dict:
    """Diff two sets of finding dicts by fingerprint.

    Returns new / fixed / still_open lists (each severity-sorted) plus per-set
    severity counts. A current finding that is marked false-positive/resolved is
    treated as not present; a previous dismissed finding that is gone is not
    counted as "fixed" (it was never real exposure)."""
    def live(fs):
        return {f["fingerprint"]: f for f in fs
                if f.get("fingerprint") and f.get("review_status") not in _DISMISSED}

    cur, prev = live(current), live(previous)
    new = [cur[k] for k in cur if k not in prev]
    fixed = [prev[k] for k in prev if k not in cur]
    still_open = [cur[k] for k in cur if k in prev]
    new, fixed, still_open = _by_severity(new), _by_severity(fixed), _by_severity(still_open)
    return {
        "new": new,
        "fixed": fixed,
        "still_open": still_open,
        "counts": {
            "new": _counts(new),
            "fixed": _counts(fixed),
            "still_open": _counts(still_open),
        },
        "totals": {"new": len(new), "fixed": len(fixed), "still_open": len(still_open)},
    }
