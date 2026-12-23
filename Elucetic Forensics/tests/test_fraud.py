"""Fraud analysis: parsing real-world formats, the planted-fraud ledger, false-alarm rates."""

import datetime as dt
import math
import random
import shutil
from collections import Counter
from pathlib import Path

import pytest

from tests.conftest import put
from elucetic.forensics import fraud

DATA = Path(__file__).with_name("data") / "fraud"


# ---- parsing ---------------------------------------------------------------------

@pytest.mark.parametrize("raw,want", [
    ("R 12 345,67", 12345.67), ("R12,345.67", 12345.67), ("12 345.67", 12345.67), ("(1 234,50)", -1234.50),
    ("-1234,5", -1234.5), ("1.234.567,89", 1234567.89), ("1,234", 1234.0), ("ZAR 999", 999.0), ("850.00-", -850.0),
    ("1 000,00 CR", -1000.0), (1500, 1500.0), (12.5, 12.5), ("", None), ("n/a", None), (None, None),
])
def test_amounts(raw, want):
    assert fraud.parse_amount(raw) == want


def test_dates_follow_the_column():
    assert fraud.date_order(["05/01/2026", "13/02/2026"]) == "dmy"
    assert fraud.date_order(["01/05/2026", "02/13/2026"]) == "mdy"
    assert fraud.date_order(["01/02/2026"]) == "dmy", "ambiguous columns default to day-first (South Africa)"
    assert fraud.parse_date("05/01/2026", "dmy") == dt.datetime(2026, 1, 5)
    assert fraud.parse_date("01/05/2026", "mdy") == dt.datetime(2026, 1, 5)
    assert fraud.parse_date("2026-01-05") == dt.datetime(2026, 1, 5)
    assert fraud.parse_date("5 Jan 2026") == dt.datetime(2026, 1, 5)
    assert fraud.parse_date("31/02/2026", "dmy") is None
    assert fraud.parse_date("05/01/26 14:30", "dmy") == dt.datetime(2026, 1, 5, 14, 30)


def test_column_mapping_prefers_exact_names():
    m = fraud.map_columns(["Txn Date", "Supplier Name", "Supplier Bank Account", "Invoice No", "Amount (ZAR)", "Captured By"])
    assert m == {"date": 0, "payee": 1, "account": 2, "reference": 3, "amount": 4, "user": 5}


def test_excel_with_title_rows_and_semicolon_csv(tmp_path):
    from openpyxl import Workbook

    wb = Workbook()
    ws = wb.active
    ws.append(["ACME (Pty) Ltd: creditor payments"])
    ws.append([])
    ws.append(["Payment Date", "Vendor", "Amount"])
    ws.append([dt.datetime(2026, 3, 2), "Alpha", 1500.25])
    ws.append([dt.datetime(2026, 3, 3), "Beta", "R 2 000,00"])
    wb.save(tmp_path / "p.xlsx")
    txns, mapping, warns = fraud.load_transactions(tmp_path / "p.xlsx")
    assert [(t.payee, t.amount, t.date.day) for t in txns] == [("Alpha", 1500.25, 2), ("Beta", 2000.0, 3)]
    (tmp_path / "p.csv").write_bytes("Datum;Begunstigde;Bedrag\n02/03/2026;Caf\xe9 Uno;1 250,00\n".encode("cp1252"))
    with pytest.raises(fraud.FraudError, match="could not find a payee column"):
        fraud.load_transactions(tmp_path / "p.csv")
    (tmp_path / "q.csv").write_bytes("Datum;Supplier;Bedrag\n02/03/2026;Caf\xe9 Uno;1 250,00\n".encode("cp1252"))
    t, _, _ = fraud.load_transactions(tmp_path / "q.csv")
    assert t[0].payee == "Café Uno" and t[0].amount == 1250.0


# ---- the planted ledger, end to end ---------------------------------------------------

PLANTED = {
    ("P1", "employee_account"), ("P1", "duplicate_ref"), ("P1", "split"), ("P2", "shared_account"),
    ("P2", "duplicate_near"), ("P3", "sequential"), ("P3", "round"), ("P3", "new_large"), ("P3", "weekend"),
}


def add(app_client, case, inbox, src, kind):
    name = f"fraud-{case['id']}-{src.name}"
    put(inbox, name, src.read_bytes())
    r = app_client.post(f"/api/cases/{case['id']}/evidence", json={
        "inbox_path": name, "label": src.stem, "kind": kind, "analyse": True})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def fraud_findings(app_client, case):
    return [f for f in app_client.get(f"/api/cases/{case['id']}/findings").json() if f["source"] == "fraud"]


def test_ledger_finds_exactly_the_planted_fraud(app_client, case, inbox):
    ev = add(app_client, case, inbox, DATA / "supplier-payments-2026.csv", "transactions")
    first = {(f["tier"], f["rule"].split(":")[0]) for f in fraud_findings(app_client, case)}
    assert first == PLANTED - {("P1", "employee_account")}, "no employee list yet"

    add(app_client, case, inbox, DATA / "employees.csv", "employees")  # re-tests the case's transactions
    fs = fraud_findings(app_client, case)
    assert {(f["tier"], f["rule"].split(":")[0]) for f in fs} == PLANTED
    emp = next(f for f in fs if f["rule"].startswith("employee_account"))
    assert "Thabo Nkosi" in emp["title"] and emp["details"]["transactions"] == 4
    split = next(f for f in fs if f["rule"].startswith("split"))
    assert "RAPID FLEET" in split["title"] and split["details"]["limit"] == 50000

    item = next(e for e in app_client.get(f"/api/cases/{case['id']}/evidence").json() if e["id"] == ev)
    meta = item["meta"]["fraud"]
    assert meta["transactions"] == 1216 and meta["employees"] == 3 and meta["columns"]["date_order"] == "day/month/year"
    assert meta["columns"]["amount"] == "Amount (ZAR)" and meta["benford"]["verdict"] in ("close conformity", "acceptable conformity")
    flagged = app_client.get(f"/api/cases/{case['id']}/transactions?flagged=true").json()
    assert flagged["total"] == meta["flagged"] and all(t["flags"] for t in flagged["transactions"])
    nk = app_client.get(f"/api/cases/{case['id']}/transactions", params={"q": "nkosi"}).json()
    assert nk["total"] == 4 and all(any("employee" in fl for fl in t["flags"]) for t in nk["transactions"])
    tl = app_client.get(f"/api/cases/{case['id']}/timeline?kind=transaction").json()
    assert tl["total"] == meta["flagged"]
    html = app_client.get(f"/api/cases/{case['id']}/report").text
    assert "transaction analysis" in html and "Benford" in html and "Thabo Nkosi" in html
    actions = [c["action"] for c in app_client.get(f"/api/cases/{case['id']}/custody").json()]
    assert "transactions analysed" in actions and "employee list read" in actions


def test_benford_catches_fabricated_amounts(app_client, case, inbox):
    add(app_client, case, inbox, DATA / "fabricated-claims.csv", "transactions")
    bf = next(f for f in fraud_findings(app_client, case) if f["rule"] == "benford")
    assert bf["tier"] == "P3" and bf["details"]["benford"]["verdict"] == "nonconformity"
    assert set(bf["details"]["benford"]["under"]) >= {1, 2}


def test_unreadable_ledger_fails_clearly(app_client, case, inbox, tmp_path):
    p = tmp_path / "bad.csv"
    p.write_text("When,Who,How much\n2026-01-01,x,1\n")
    add(app_client, case, inbox, p, "transactions")
    j = next(j for j in app_client.get(f"/api/cases/{case['id']}/jobs").json() if j["kind"] == "fraud_analysis")
    assert j["status"] == "failed" and "Columns found: When, Who, How much" in j["error"]


# ---- false alarms ---------------------------------------------------------------------

def clean_ledger(seed, vendors=60, n=1200):
    rng = random.Random(seed)
    sup = [(f"SUPPLIER {i}", str(rng.randint(10**9, 10**10 - 1)), rng.randint(1000, 90000), rng.uniform(7.5, 10.5))
           for i in range(vendors)]
    inv, out, start = {s[0]: s[2] for s in sup}, [], dt.date(2026, 1, 5)
    for k in range(n):
        s = rng.choice(sup)
        d = start + dt.timedelta(days=rng.randint(0, 345))
        while d.weekday() >= 5:
            d += dt.timedelta(days=1)
        a = round(math.exp(rng.gauss(s[3], 0.9)), 2)
        if a % 1000 == 0:
            a += 0.37
        inv[s[0]] += rng.randint(3, 40)
        out.append(fraud.Txn(row=k + 2, date=dt.datetime(d.year, d.month, d.day), amount=a, payee=s[0], account=s[1],
                             reference=f"INV-{inv[s[0]]}"))
    return out


def test_false_alarm_rate_on_clean_ledgers():
    """Thirty honest ledgers: only the 'possible split' heuristic may fire, and rarely."""
    c = Counter()
    for seed in range(30):
        found, _ = fraud.evaluate(clean_ledger(seed))
        c.update((f["tier"], f["rule"].split(":")[0]) for f in found)
    assert set(r for _, r in c) <= {"split"}, c
    assert c[("P1", "split")] <= 2 and c[("P3", "split")] <= 10, c
