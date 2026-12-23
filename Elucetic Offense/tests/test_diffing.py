from elucetic import diffing


def F(fp, sev="high", title="t", status="open"):
    return {"fingerprint": fp, "severity": sev, "title": title,
            "review_status": status, "matched_at": "u", "target": "t"}


def test_diff_classifies_new_fixed_and_still_open():
    d = diffing.diff_findings([F("a"), F("c")], [F("a"), F("b")])
    assert {f["fingerprint"] for f in d["new"]} == {"c"}
    assert {f["fingerprint"] for f in d["fixed"]} == {"b"}
    assert {f["fingerprint"] for f in d["still_open"]} == {"a"}
    assert d["totals"] == {"new": 1, "fixed": 1, "still_open": 1}


def test_diff_ignores_dismissed_findings():
    # A dismissed current finding is not "present"; a dismissed previous one
    # that is gone is not counted as "fixed" (it was never real exposure).
    d = diffing.diff_findings([F("a", status="resolved"), F("c")], [F("b", status="false_positive")])
    assert {f["fingerprint"] for f in d["new"]} == {"c"}
    assert d["fixed"] == [] and d["still_open"] == []


def test_diff_with_no_previous_is_all_new():
    d = diffing.diff_findings([F("a"), F("b")], [])
    assert d["totals"] == {"new": 2, "fixed": 0, "still_open": 0}


def test_diff_lists_are_severity_sorted():
    d = diffing.diff_findings([F("x", "low"), F("y", "critical"), F("z", "medium")], [])
    assert [f["fingerprint"] for f in d["new"]] == ["y", "z", "x"]
