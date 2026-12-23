"""Guards for the 2.11.3 efficiency work: each optimisation must return
exactly what the code it replaced returned, and the query counts it was meant
to remove must stay removed."""

import contextlib

from sqlalchemy import event, select
from sqlalchemy.exc import IntegrityError

from elucetic import notify, orchestrator
from elucetic.db import get_engine, session_scope
from elucetic.engines.base import AssetData, EngineResult, FindingData
from elucetic.models import Asset, EngineRun, Finding, Scan, utcnow


@contextlib.contextmanager
def count_statements():
    seen = []

    def _on(conn, cursor, statement, *a):
        seen.append(statement)

    eng = get_engine()
    event.listen(eng, "before_cursor_execute", _on)
    try:
        yield seen
    finally:
        event.remove(eng, "before_cursor_execute", _on)


# ---- persist_results: batched version == original per-row version ---------

def _old_persist(scan_id, run_id, engine_id, result):
    """The pre-2.11.3 implementation, verbatim, as the reference."""
    _key = orchestrator._key
    stored = 0
    with session_scope() as s:
        for f in result.findings:
            finding_key = _key(f.target, engine_id, f.check_id)
            fingerprint = _key(finding_key, f.matched_at, f.title)
            exists = s.scalar(
                select(Finding.id).where(Finding.scan_id == scan_id, Finding.fingerprint == fingerprint)
            )
            if exists:
                continue
            prior = s.scalars(
                select(Finding).where(Finding.finding_key == finding_key).order_by(Finding.created_at)
            ).all()
            first_seen = prior[0].first_seen if prior else utcnow()
            triaged = [p for p in prior if p.review_status != "open"]
            review_status, review_notes = (
                (triaged[-1].review_status, triaged[-1].review_notes) if triaged else ("open", "")
            )
            s.add(Finding(
                scan_id=scan_id, engine=engine_id, target=f.target[:300], title=f.title[:500],
                severity=f.severity, severity_source=f.severity_source[:200], cvss=f.cvss,
                cve=f.cve[:200], category=f.category[:60], description=f.description,
                evidence=f.evidence, matched_at=f.matched_at[:1000], references=f.references,
                finding_key=finding_key, fingerprint=fingerprint, review_status=review_status,
                review_notes=review_notes, first_seen=first_seen,
            ))
            s.flush()
            stored += 1
        for a in result.assets:
            value = a.value.strip().lower().rstrip("/")[:500]
            if not value:
                continue
            asset = s.scalar(select(Asset).where(Asset.value == value))
            if asset is None:
                asset = Asset(value=value, kind=a.kind, sources=[], services=[])
                s.add(asset)
            if a.source not in (asset.sources or []):
                asset.sources = [*(asset.sources or []), a.source]
            if a.service and a.service not in (asset.services or []):
                asset.services = [*(asset.services or []), a.service][-50:]
            asset.last_seen = utcnow()
            s.flush()
        run = s.get(EngineRun, run_id)
        if run is not None:
            run.findings_count = (run.findings_count or 0) + stored
    return stored


def _new_scan(engagement_id, engine="nuclei"):
    # Terminal status: these are fixtures for persistence/listing, and queued
    # rows would count against MAX_ACTIVE_SCANS for every later test.
    with session_scope() as s:
        scan = Scan(target="x.test", engines=[engine], options={}, engagement_id=engagement_id,
                    status="completed", progress=100)
        s.add(scan)
        s.flush()
        run = EngineRun(scan_id=scan.id, engine=engine, stage=3)
        s.add(run)
        s.flush()
        return scan.id, run.id


def _f(ns, check, matched, title="T"):
    return FindingData(title=f"{title} {check}", severity="high", target=f"{ns}.test",
                       check_id=check, matched_at=matched)


def _a(ns, name, source, service=None):
    return AssetData(value=f"https://{name}.{ns}.test/", kind="url", source=source, service=service)


def _scenario(persist, ns, engagement_id):
    """Two scans of the same target with triage in between; returns a
    namespace-free description of everything persisted."""
    a_scan, a_run = _new_scan(engagement_id)
    first = EngineResult(
        findings=[_f(ns, "k1", "m1"), _f(ns, "k1", "m1"), _f(ns, "k2", "m2"), _f(ns, "k3", "m3")],
        assets=[_a(ns, "a1", "httpx", "http"), _a(ns, "a1", "nmap", "ssh"), _a(ns, "a2", "httpx"),
                AssetData(value="   ", kind="url", source="httpx")],
    )
    counts = [persist(a_scan, a_run, "nuclei", first)]
    with session_scope() as s:
        for f in s.scalars(select(Finding).where(Finding.scan_id == a_scan)):
            if f.title.endswith("k1"):
                f.review_status, f.review_notes = "false_positive", "fp-note"
            if f.title.endswith("k2"):
                f.review_status, f.review_notes = "confirmed", "c-note"

    b_scan, b_run = _new_scan(engagement_id)
    second = EngineResult(
        findings=[_f(ns, "k1", "m1b"), _f(ns, "k1", "m1c"), _f(ns, "k2", "m2"), _f(ns, "k3", "m3"),
                  _f(ns, "k4", "m4"), _f(ns, "k4", "m4b")],
        assets=[_a(ns, "a1", "katana"), _a(ns, "a2", "httpx", "https"), _a(ns, "a3", "katana"),
                _a(ns, "a3", "katana")],
    )
    counts.append(persist(b_scan, b_run, "nuclei", second))
    counts.append(persist(b_scan, b_run, "nuclei", second))  # replay: all duplicates

    # Re-triage the most recent k1 sighting (m1c, stored after m1b); a third
    # scan must inherit that LATEST decision, not A's original one.
    with session_scope() as s:
        for f in s.scalars(select(Finding).where(Finding.scan_id == b_scan)):
            if f.title.endswith("k1") and f.matched_at == "m1c":
                f.review_status, f.review_notes = "accepted_risk", "ar-note"
    c_scan, c_run = _new_scan(engagement_id)
    counts.append(persist(c_scan, c_run, "nuclei", EngineResult(findings=[_f(ns, "k1", "m1d")])))

    with session_scope() as s:
        first_seen_a = {f.title: f.first_seen for f in s.scalars(select(Finding).where(Finding.scan_id == a_scan))}

        def describe(scan_id):
            return sorted(
                (f.title, f.matched_at.replace(ns, "NS"), f.review_status, f.review_notes,
                 f.first_seen == first_seen_a.get(f.title))
                for f in s.scalars(select(Finding).where(Finding.scan_id == scan_id))
            )

        assets = sorted(
            (a.value.replace(ns, "NS"), tuple(a.sources), tuple(a.services))
            for a in s.scalars(select(Asset).where(Asset.value.like(f"%.{ns}.test%")))
        )
        run_counts = [s.get(EngineRun, a_run).findings_count, s.get(EngineRun, b_run).findings_count]
        # Within the B scan, two new sightings of the same new key share first_seen.
        k4 = [f.first_seen for f in s.scalars(select(Finding).where(Finding.scan_id == b_scan))
              if f.title.endswith("k4")]
        return {"counts": counts, "a": describe(a_scan), "b": describe(b_scan), "c": describe(c_scan),
                "assets": assets, "run_counts": run_counts, "k4_same_first_seen": len(set(k4)) == 1}


def test_batched_persist_matches_original(app_client, engagement):
    old = _scenario(_old_persist, "old", engagement["id"])
    new = _scenario(orchestrator.persist_results, "new", engagement["id"])
    assert new == old
    # And the expected semantics, spelled out.
    # A: the in-batch duplicate of k1 is dropped. B: all six are new to B.
    # Replaying B's batch stores nothing.
    assert new["counts"] == [3, 6, 0, 1]
    assert [r[2:] for r in new["c"]] == [("accepted_risk", "ar-note", True)]
    assert new["run_counts"] == [3, 6]
    b_rows = new["b"]
    # Both B sightings of k1 inherited A's false_positive when stored; m1c was
    # then re-triaged by hand (snapshot is taken at the end).
    assert [(r[1], r[2:]) for r in b_rows if r[0] == "T k1"] == [
        ("m1b", ("false_positive", "fp-note", True)), ("m1c", ("accepted_risk", "ar-note", True))]
    assert [r[2:] for r in b_rows if r[0] == "T k2"] == [("confirmed", "c-note", True)]
    assert [r[2:] for r in b_rows if r[0] == "T k3"] == [("open", "", True)]
    assert new["k4_same_first_seen"]
    a1 = next(x for x in new["assets"] if x[0].startswith("https://a1."))
    assert a1[1] == ("httpx", "nmap", "katana") and a1[2] == ("http", "ssh")


def test_first_seen_comes_from_earliest_sighting(app_client, engagement):
    """Legacy rows can disagree on first_seen; the earliest-created sighting
    wins, exactly as before."""
    import datetime as dt

    old_scan, _ = _new_scan(engagement["id"])
    f = _f("legacy", "c1", "m1")
    key = orchestrator._key(f.target, "nuclei", f.check_id)
    t0 = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    with session_scope() as s:
        for i, (created, first) in enumerate([(t0, t0), (t0 + dt.timedelta(days=5), t0 + dt.timedelta(days=4))]):
            s.add(Finding(scan_id=old_scan, engine="nuclei", target=f.target, title=f.title, severity="high",
                          finding_key=key, fingerprint=f"legacy-{i}", created_at=created, first_seen=first))
    new_scan, run_id = _new_scan(engagement["id"])
    assert orchestrator.persist_results(new_scan, run_id, "nuclei", EngineResult(findings=[f])) == 1
    with session_scope() as s:
        got = s.scalar(select(Finding.first_seen).where(Finding.scan_id == new_scan))
    # Compare instants: PostgreSQL returns the session's zone, SQLite a naive UTC.
    if got.tzinfo is None:
        got = got.replace(tzinfo=dt.timezone.utc)
    assert got == t0


def test_batched_persist_query_count_is_flat(app_client, engagement):
    scan_id, run_id = _new_scan(engagement["id"])

    def run(n, tag):
        res = EngineResult(
            findings=[_f(f"q{tag}", f"c{i}", f"m{i}") for i in range(n)],
            assets=[_a(f"q{tag}", f"h{i}", "katana") for i in range(n)],
        )
        with count_statements() as seen:
            stored = orchestrator.persist_results(scan_id, run_id, "nuclei", res)
        assert stored == n
        return len([s for s in seen if s.lstrip().upper().startswith("SELECT")])

    # Lookups no longer scale with the number of findings/assets.
    assert run(20, "s") == run(400, "l") <= 8


def test_persist_retries_once_on_parallel_insert(app_client, engagement, monkeypatch):
    scan_id, run_id = _new_scan(engagement["id"])
    real = orchestrator._persist_results_once
    calls = {"n": 0}

    def flaky(*args):
        calls["n"] += 1
        if calls["n"] == 1:
            raise IntegrityError("INSERT", {}, Exception("UNIQUE constraint failed: assets.value"))
        return real(*args)

    monkeypatch.setattr(orchestrator, "_persist_results_once", flaky)
    res = EngineResult(findings=[_f("retry", "c1", "m1")], assets=[_a("retry", "h", "httpx")])
    assert orchestrator.persist_results(scan_id, run_id, "nuclei", res) == 1
    assert calls["n"] == 2


# ---- scan list / live stream: queries no longer grow with scan count -------

def test_scan_list_query_count_is_flat(app_client, engagement):
    def selects():
        with count_statements() as seen:
            r = app_client.get("/api/scans?limit=500")
        assert r.status_code == 200 and all("runs" in sc for sc in r.json())
        return len([s for s in seen if s.lstrip().upper().startswith("SELECT")])

    before = selects()
    for _ in range(12):
        _new_scan(engagement["id"])
    assert selects() == before <= 3


def test_stream_snapshot_uses_eager_runs(app_client, engagement):
    from elucetic.api import _recent_scans, scan_out

    for _ in range(5):
        _new_scan(engagement["id"])
    with count_statements() as seen:
        with session_scope() as s:
            out = [scan_out(r) for r in _recent_scans(s, 50)]
    assert out and all(isinstance(sc["runs"], list) for sc in out)
    assert len([q for q in seen if q.lstrip().upper().startswith("SELECT")]) <= 2


# ---- console log tail == whole-file read ---------------------------------

def _old_log(path, n):
    text = path.read_text(encoding="utf-8", errors="replace").replace("\r", "\n")
    out = [ln for ln in text.splitlines() if ln.strip()]
    return out[-n:]


def test_log_tail_matches_whole_file_read(tmp_path):
    from elucetic.api import _tail_log_lines

    parts = []
    for i in range(700):
        parts.append(f"line {i} ünïcødé € 日本語 " + "x" * (i % 37))
        parts.append("\r:: Progress: [%d/700] ::" % i if i % 3 else "")
        parts.append("\r\n" if i % 5 == 0 else "\n")
        if i % 11 == 0:
            parts.append("   \n\n")
    path = tmp_path / "console.log"
    path.write_bytes("".join(parts).encode("utf-8"))
    for n in (1, 2, 3, 17, 200, 400, 2000, 5000):
        for block in (5, 7, 64, 1000, 65536):
            assert _tail_log_lines(path, n, block=block) == _old_log(path, n), (n, block)
    # n <= 0 keeps the historical "everything" behaviour.
    assert _tail_log_lines(path, 0) == _old_log(path, 0)
    empty = tmp_path / "empty.log"
    empty.write_bytes(b"")
    assert _tail_log_lines(empty, 50) == []


# ---- notify: no sinks means no database work ------------------------------

def test_notify_without_sinks_skips_database(app_client, engagement):
    from elucetic.config import Settings

    scan_id, _ = _new_scan(engagement["id"])
    s = Settings(
        slack_webhook="", webhook_url="", smtp_host="", notify_email_to="",
        jira_url="", jira_user="", jira_token="", jira_project="",
        ado_org_url="", ado_project="", ado_pat="",
        notify_min_severity="high", notify_on_status="completed,partial",
    )
    with count_statements() as seen:
        out = notify.dispatch_scan_complete(scan_id, settings=s)
    assert out.get("skipped") is True and "no integrations" in out["reason"]
    assert seen == []
