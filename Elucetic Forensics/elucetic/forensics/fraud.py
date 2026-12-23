"""Fraud analysis of payment and transaction exports (CSV or Excel).

Reading: column names are matched against common accounting headings, amounts
in local formats (R 1 234,56 · 1,234.56 · (1 234.56) · -1234,5) and dates in
ISO, day-first or month-first order (decided per column from the data).

Tests, each producing ranked findings with the transactions behind them:
duplicate payments, payments split to stay under an approval limit, round
amounts, weekend postings, Benford's law (first digits, Nigrini's MAD),
sequential invoice numbers from one payee, a large first payment to a new
payee, and payees that share a bank account with an employee."""

from __future__ import annotations

import csv
import datetime as dt
import io
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

# Heading synonyms, lower-case, punctuation-free.
COLUMNS = {
    "date": ["date", "transaction date", "payment date", "posting date", "posted", "value date", "txn date", "paid on",
             "document date", "invoice date", "datum"],
    "amount": ["amount", "value", "payment amount", "total", "amount paid", "net amount", "gross amount", "debit",
               "amount zar", "amount r", "zar", "bedrag"],
    "payee": ["payee", "vendor", "supplier", "beneficiary", "creditor", "paid to", "recipient", "vendor name",
              "supplier name", "beneficiary name", "name", "counterparty", "claimant", "account name", "customer",
              "member", "debtor", "client"],
    "account": ["bank account", "account number", "beneficiary account", "account no", "acc no", "iban",
                "payee account", "vendor bank account", "supplier bank account", "account"],
    "reference": ["invoice", "invoice number", "invoice no", "reference", "ref", "document number", "doc no",
                  "voucher", "voucher number", "transaction id", "payment reference"],
    "description": ["description", "narration", "details", "memo", "narrative", "particulars", "purpose", "comment"],
    "user": ["captured by", "created by", "user", "approver", "approved by", "authorised by", "authorized by", "clerk"],
}
REQUIRED = ("date", "amount", "payee")
EMPLOYEE_COLUMNS = {"name": ["name", "employee", "employee name", "full name", "staff name"],
                    "account": COLUMNS["account"] + ["salary account"], "id": ["employee id", "staff number", "id", "emp no"]}
THRESHOLDS = [1_000, 2_000, 5_000, 10_000, 20_000, 25_000, 50_000, 100_000, 200_000, 250_000, 500_000, 1_000_000,
              2_000_000, 5_000_000]
# Benford's first-digit expectations and Nigrini's MAD conformity bands.
BENFORD = {d: math.log10(1 + 1 / d) for d in range(1, 10)}
MAD_BANDS = [(0.006, "close conformity"), (0.012, "acceptable conformity"), (0.015, "marginal conformity")]


class FraudError(ValueError):
    pass


def _norm(h: str) -> str:
    return re.sub(r"[^a-z0-9 ]+", " ", str(h or "").lower()).strip()


def map_columns(headers: list[str], spec: dict[str, list[str]] = COLUMNS) -> dict[str, int]:
    """Field -> column index. Exact synonym matches win over partial ones."""
    norm = [re.sub(r"\s+", " ", _norm(h)) for h in headers]
    out: dict[str, int] = {}
    used: set[int] = set()
    for exact in (True, False):
        for fld, names in spec.items():
            if fld in out:
                continue
            for i, h in enumerate(norm):
                if i in used or not h:
                    continue
                hit = h in names if exact else any(n in h for n in names if len(n) > 3)
                if hit:
                    out[fld] = i
                    used.add(i)
                    break
    return out


_CURRENCY = re.compile(r"[^\d,.\-()+]")


def parse_amount(v) -> float | None:
    if v is None:
        return None
    if isinstance(v, (int, float)):
        return float(v) if math.isfinite(v) else None
    s = str(v).strip()
    if not s:
        return None
    s = re.sub(r"^[\u2212\u2013\u2012]|[\u2212\u2013\u2012]$", "-", s)  # typographic minus signs
    neg = s.startswith("(") and s.endswith(")") or s.endswith("-") or "cr" in s.lower()[-3:]
    s = _CURRENCY.sub("", s.replace(" ", "").replace(" ", "")).strip("()+")
    if s.startswith("-"):
        neg, s = True, s[1:]
    s = s.rstrip("-")
    if not s or not re.search(r"\d", s):
        return None
    if "," in s and "." in s:
        dec = "," if s.rfind(",") > s.rfind(".") else "."
        s = s.replace("." if dec == "," else ",", "").replace(",", ".")
    elif "," in s:
        parts = s.split(",")
        s = s.replace(",", ".") if len(parts) == 2 and len(parts[1]) in (1, 2) else s.replace(",", "")
    elif s.count(".") > 1:
        s = s.replace(".", "")
    try:
        x = float(s)
    except ValueError:
        return None
    return -x if neg else x


_DATE_FORMATS = ["%Y-%m-%d", "%Y/%m/%d", "%Y%m%d", "%d %b %Y", "%d %B %Y", "%b %d %Y", "%d-%b-%Y", "%d-%b-%y"]


def date_order(values: list[str]) -> str:
    """'dmy' or 'mdy' for slash/dot/dash dates, decided from the column."""
    first_big = second_big = False
    for v in values:
        m = re.match(r"^\s*(\d{1,2})[/.\-](\d{1,2})[/.\-](\d{2,4})", str(v))
        if m:
            a, b = int(m.group(1)), int(m.group(2))
            first_big |= a > 12
            second_big |= b > 12
    return "mdy" if second_big and not first_big else "dmy"


def parse_date(v, order: str = "dmy") -> dt.datetime | None:
    if v is None or v == "":
        return None
    if isinstance(v, dt.datetime):
        return v
    if isinstance(v, dt.date):
        return dt.datetime(v.year, v.month, v.day)
    s = str(v).strip()
    try:
        return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        pass
    m = re.match(r"^(\d{1,2})[/.\-](\d{1,2})[/.\-](\d{2,4})(?:[ T](\d{1,2}):(\d{2})(?::(\d{2}))?)?", s)
    if m:
        a, b, y = int(m.group(1)), int(m.group(2)), int(m.group(3))
        y += 2000 if y < 100 else 0
        d, mo = (a, b) if order == "dmy" else (b, a)
        try:
            return dt.datetime(y, mo, d, int(m.group(4) or 0), int(m.group(5) or 0), int(m.group(6) or 0))
        except ValueError:
            return None
    for f in _DATE_FORMATS:
        try:
            return dt.datetime.strptime(s.replace(",", ""), f)
        except ValueError:
            continue
    return None


def read_table(path: Path) -> tuple[list[str], list[list], list[int]]:
    """Headers, rows, and each row's number in the file itself (as a spreadsheet
    shows it), from CSV/TSV or the first non-empty sheet of an .xlsx."""
    suffix = path.suffix.lower()
    if suffix in (".xlsx", ".xlsm"):
        from openpyxl import load_workbook

        wb = load_workbook(path, read_only=True, data_only=True)
        for ws in wb.worksheets:
            rows = [(n, list(r)) for n, r in enumerate(ws.iter_rows(values_only=True), start=1)
                    if any(c not in (None, "") for c in r)]
            if rows:
                h = _header_row([r for _, r in rows])
                return [str(c or "").strip() for c in rows[h][1]], [r for _, r in rows[h + 1:]], [n for n, _ in rows[h + 1:]]
        raise FraudError("the workbook has no data")
    if suffix in (".csv", ".tsv", ".txt"):
        raw = path.read_bytes()
        for enc in ("utf-8-sig", "cp1252", "latin-1"):
            try:
                text = raw.decode(enc)
                break
            except UnicodeDecodeError:
                continue
        sample = text[:20000]
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
        except csv.Error:
            dialect = csv.excel_tab if suffix == ".tsv" else csv.excel
        rows = [(n, r) for n, r in enumerate(csv.reader(io.StringIO(text, newline=""), dialect), start=1)
                if any(c.strip() for c in r)]
        if not rows:
            raise FraudError("the file has no data")
        h = _header_row([r for _, r in rows])
        return [c.strip() for c in rows[h][1]], [r for _, r in rows[h + 1:]], [n for n, _ in rows[h + 1:]]
    raise FraudError("transaction evidence must be a .csv, .tsv or .xlsx file")


def _header_row(rows: list[list]) -> int:
    """The header is the first of the top rows that names a date and an amount column."""
    for i, r in enumerate(rows[:15]):
        m = map_columns([str(c or "") for c in r])
        if "date" in m and "amount" in m:
            return i
    return 0


def _account_text(v) -> str:
    """An account number as written. Excel hands numbers over as 62001234567.0."""
    if isinstance(v, float) and v.is_integer():
        v = int(v)
    return re.sub(r"[\s\-]", "", str(v if v is not None else ""))[:64]


def _account_key(acc: str) -> str:
    """What two notations of one account have in common: exports drop leading
    zeros or add ".0". Empty for what is no account number ("N/A", "0", "TBC"),
    or every payee without one would seem to share an account."""
    acc = re.sub(r"\.0+$", "", acc).lower().lstrip("0")
    return acc if sum(c.isdigit() for c in acc) >= 5 else ""


@dataclass
class Txn:
    row: int
    date: dt.datetime | None
    amount: float
    payee: str
    account: str = ""
    reference: str = ""
    description: str = ""
    user: str = ""
    raw: dict = field(default_factory=dict)


def load_transactions(path: Path) -> tuple[list[Txn], dict, list[str]]:
    headers, rows, numbers = read_table(path)
    cols = map_columns(headers)
    missing = [f for f in REQUIRED if f not in cols]
    if missing:
        raise FraudError(f"could not find a {', '.join(missing)} column. Columns found: {', '.join(h for h in headers if h)}. "
                         "Rename the headings (for example Date, Amount, Payee) and add the file again.")
    order = date_order([r[cols["date"]] for r in rows if cols["date"] < len(r)])
    txns, warnings, bad = [], [], 0

    def cell(r, f):
        i = cols.get(f)
        return r[i] if i is not None and i < len(r) else None

    for n, r in zip(numbers, rows):
        amt = parse_amount(cell(r, "amount"))
        when = parse_date(cell(r, "date"), order)
        payee = str(cell(r, "payee") or "").strip()
        if amt is None or not payee:
            bad += 1
            continue
        txns.append(Txn(row=n, date=when, amount=amt, payee=payee[:200],
                        account=_account_text(cell(r, "account")),
                        reference=str(cell(r, "reference") or "").strip()[:120],
                        description=str(cell(r, "description") or "").strip()[:300],
                        user=str(cell(r, "user") or "").strip()[:120],
                        raw={headers[i] or f"col{i + 1}": (str(v) if v is not None else "") for i, v in enumerate(r)
                             if i < len(headers)}))
    if bad:
        warnings.append(f"{bad} row(s) without a readable amount or payee were skipped")
    undated = sum(1 for t in txns if t.date is None)
    if undated:
        warnings.append(f"{undated} row(s) have no readable date; date-based tests skip them")
    mapping = {f: headers[i] for f, i in cols.items()}
    mapping["date_order"] = "day/month/year" if order == "dmy" else "month/day/year"
    if not txns:
        raise FraudError("no rows with an amount and a payee could be read")
    return txns, mapping, warnings


def load_employees(path: Path) -> list[dict]:
    headers, rows, _ = read_table(path)
    cols = map_columns(headers, EMPLOYEE_COLUMNS)
    if "name" not in cols or "account" not in cols:
        raise FraudError("an employee list needs a name column and a bank account column")
    out = []
    for r in rows:
        name = str((r[cols["name"]] if cols["name"] < len(r) else "") or "").strip()
        acc = _account_text(r[cols["account"]] if cols["account"] < len(r) else "")
        if name and acc:
            out.append({"name": name, "account": acc,
                        "id": _account_text(r[cols["id"]]) if "id" in cols and cols["id"] < len(r) else ""})
    return out


# ---- tests ----------------------------------------------------------------------

def _payee_key(p: str) -> str:
    raw = p
    p = re.sub(r"\b(pty|ltd|limited|cc|inc|llc|co|company|the|t/a|trading as)\b", " ", p.lower())
    # A name with nothing left (another alphabet, or only such words) stands for itself.
    return re.sub(r"[^a-z0-9]+", "", p) or raw.lower().strip()


def _money(x: float) -> str:
    return f"{x:,.2f}".replace(",", " ")


def _f(rule, title, tier, score, reasons, rows, extra=None):
    return {"rule": rule[:80], "title": title[:300], "tier": tier, "score": score,
            "severity": {"P1": "critical", "P2": "high", "P3": "medium"}.get(tier, "low"),
            "description": "", "reasons": reasons, "pid": None,
            "details": {"rows": sorted(set(rows))[:500], "transactions": len(set(rows)), **(extra or {})}}


def benford(amounts: list[float]) -> dict | None:
    """First-digit test on amounts of 10 or more. None below 300 amounts (too few to judge)."""
    digits = [int(str(int(abs(a)))[0]) for a in amounts if abs(a) >= 10]
    n = len(digits)
    if n < 300:
        return None
    counts = Counter(digits)
    actual = {d: counts.get(d, 0) / n for d in range(1, 10)}
    mad = sum(abs(actual[d] - BENFORD[d]) for d in range(1, 10)) / 9
    verdict = next((label for limit, label in MAD_BANDS if mad <= limit), "nonconformity")
    # z-statistic per digit, with continuity correction (Nigrini)
    z = {}
    for d in range(1, 10):
        p = BENFORD[d]
        z[d] = (abs(actual[d] - p) - 1 / (2 * n)) / math.sqrt(p * (1 - p) / n)
    return {"n": n, "mad": round(mad, 5), "verdict": verdict,
            "actual": {d: round(actual[d], 4) for d in actual}, "expected": {d: round(BENFORD[d], 4) for d in BENFORD},
            "over": [d for d in range(1, 10) if z[d] > 1.96 and actual[d] > BENFORD[d]],
            "under": [d for d in range(1, 10) if z[d] > 1.96 and actual[d] < BENFORD[d]]}


def evaluate(txns: list[Txn], employees: list[dict] | None = None) -> tuple[list[dict], dict]:
    out: list[dict] = []
    pays = [t for t in txns if t.amount > 0]
    by_payee: dict[str, list[Txn]] = defaultdict(list)
    for t in pays:
        by_payee[_payee_key(t.payee)].append(t)
    for v in by_payee.values():
        v.sort(key=lambda t: (t.date or dt.datetime.max, t.row))
    name = {k: v[0].payee for k, v in by_payee.items()}

    # 1. Duplicate payments: same payee and amount, same reference or within 30 days.
    for k, ts in by_payee.items():
        groups = defaultdict(list)
        for t in ts:
            groups[round(t.amount, 2)].append(t)
        for amt, g in groups.items():
            if len(g) < 2:
                continue
            same_ref = defaultdict(list)
            for t in g:
                if t.reference:
                    same_ref[t.reference.lower()].append(t)
            ref_dups = [x for x in same_ref.values() if len(x) > 1]
            near = [(a, b) for a, b in zip(g, g[1:]) if a.date and b.date and (b.date - a.date).days <= 30]
            if ref_dups:
                rows = [t.row for x in ref_dups for t in x]
                out.append(_f(f"duplicate_ref:{k}:{amt}", f"Duplicate payment to {name[k]}: {_money(amt)} paid more "
                              f"than once against the same reference", "P1", 92,
                              [f"Reference {ref_dups[0][0].reference} was paid {len(ref_dups[0])} times "
                               f"({_money(amt)} each)", "The same invoice paid twice is either an error to recover or fraud"],
                              rows, {"payee": name[k], "amount": amt}))
            elif near:
                rows = sorted({t.row for pair in near for t in pair})
                out.append(_f(f"duplicate_near:{k}:{amt}", f"Possible duplicate payment to {name[k]}: {_money(amt)} "
                              f"paid {len(rows)} times within 30 days", "P2", 76,
                              ["Identical amounts to the same payee on "
                               + ", ".join(f"{t.date:%Y-%m-%d}" for t in g if t.row in rows)[:200],
                               "Check whether these are separate invoices"], rows, {"payee": name[k], "amount": amt}))

    # 2. Split payments just under an approval limit (within 5% of it). Three or
    #    more within 14 days is the classic pattern (P1). Two happen by chance
    #    across many payees and limits, so two count only when processed within 2
    #    days, and then as a possible split (P3). Thresholds were chosen by
    #    measuring false alarms on 50 clean simulated ledgers of two sizes.
    def _windows(items, days):
        best: list[Txn] = []
        for i, t in enumerate(items):
            win = [u for u in items[i:] if (u.date - t.date).days <= days]
            if len(win) > len(best):
                best = win
        return best

    for k, ts in by_payee.items():
        for limit in THRESHOLDS:
            under, refs = [], set()
            for t in ts:
                if t.date and 0.95 * limit <= t.amount < limit:
                    key = (t.reference or "").lower()
                    if key and key in refs:
                        continue  # the same invoice again is a duplicate, not a split
                    refs.add(key)
                    under.append(t)
            if len(under) < 2:
                continue
            best = _windows(under, 14)
            if len(best) >= 3:
                tier, score, days = "P1", 90, 14
            else:
                best = _windows(under, 2)
                if len(best) < 2:
                    continue
                tier, score, days = "P3", 46, 2
            total = sum(t.amount for t in best)
            if total < limit:
                continue
            out.append(_f(f"split:{k}:{limit}",
                          f"Payments to {name[k]} kept just under {_money(limit)}" if tier == "P1"
                          else f"Possible split payment to {name[k]} under {_money(limit)}", tier, score,
                          [f"{len(best)} payments of {', '.join(_money(t.amount) for t in best[:6])} within {days} days",
                           f"Together {_money(total)}, over the {_money(limit)} level; each alone stays below it",
                           "Splitting a purchase to avoid an approval limit is a classic control bypass"
                           + ("" if tier == "P1" else "; two such payments can also happen by chance, so check the invoices")],
                          [t.row for t in best], {"payee": name[k], "limit": limit, "total": round(total, 2)}))
            break  # report the lowest limit the pattern sits under

    # 3. Round amounts to one payee.
    for k, ts in by_payee.items():
        roundish = [t for t in ts if t.amount >= 1000 and t.amount % 1000 == 0]
        if len(roundish) >= 3 and len(roundish) / len(ts) >= 0.5:
            out.append(_f(f"round:{k}", f"{name[k]} is mostly paid round amounts", "P3", 52,
                          [f"{len(roundish)} of {len(ts)} payments are exact thousands",
                           "Real invoices rarely come to round sums; estimates and fabricated invoices often do"],
                          [t.row for t in roundish], {"payee": name[k]}))

    # 4. Weekend postings.
    weekend = [t for t in pays if t.date and t.date.weekday() >= 5]
    if weekend and len(weekend) / max(1, sum(1 for t in pays if t.date)) < 0.2:  # rare here, so notable
        by_user = Counter(t.user for t in weekend if t.user)
        out.append(_f("weekend", f"{len(weekend)} payment(s) dated on a weekend", "P3", 45,
                      ["Payments are rarely processed on Saturdays or Sundays in this ledger"]
                      + ([f"Captured by: {', '.join(f'{u} ({n})' for u, n in by_user.most_common(3))}"] if by_user else []),
                      [t.row for t in weekend], {"total": round(sum(t.amount for t in weekend), 2)}))

    # 5. Benford's law.
    bf = benford([t.amount for t in pays])
    if bf and bf["verdict"] == "nonconformity":
        out.append(_f("benford", "Amounts do not follow Benford's law", "P3", 50,
                      [f"First-digit MAD {bf['mad']} over {bf['n']} amounts: nonconformity (Nigrini's threshold 0.015)"]
                      + ([f"Too many amounts start with {', '.join(map(str, bf['over']))}"] if bf["over"] else [])
                      + ([f"Too few start with {', '.join(map(str, bf['under']))}"] if bf["under"] else []),
                      [t.row for t in pays if abs(t.amount) >= 10 and int(str(int(abs(t.amount)))[0]) in bf["over"]][:500],
                      {"benford": bf}))

    # 6. Sequential invoice numbers from one payee.
    for k, ts in by_payee.items():
        nums = sorted(((int(m.group(1)), t) for t in ts for m in [re.search(r"(\d{3,})\D*$", t.reference or "")] if m),
                      key=lambda x: (x[0], x[1].row))
        if len(nums) < 3:
            continue
        run, best = [nums[0]], []
        for prev, cur in zip(nums, nums[1:]):
            run = run + [cur] if cur[0] - prev[0] == 1 else [cur]
            best = max(best, run, key=len)
        if len(best) >= 3:
            out.append(_f(f"sequential:{k}", f"{name[k]} issued consecutive invoice numbers", "P3", 55,
                          [f"Invoices {best[0][1].reference} to {best[-1][1].reference} are consecutive",
                           "A real supplier invoices other customers in between; consecutive numbers suggest "
                           "this payer is its only customer, as with a fictitious vendor"],
                          [t.row for _, t in best], {"payee": name[k]}))

    # 7. Large first payment to a payee seen only a few times.
    amounts = sorted(t.amount for t in pays)
    if len(amounts) >= 20:
        p95 = amounts[int(0.95 * (len(amounts) - 1))]
        for k, ts in by_payee.items():
            first = ts[0]
            if len(ts) <= 2 and first.amount >= p95 and first.date:
                out.append(_f(f"new_large:{k}", f"Large payment to a little-used payee: {name[k]}", "P3", 48,
                              [f"First payment {_money(first.amount)} on {first.date:%Y-%m-%d} is in the top 5% of all payments",
                               f"The payee appears {len(ts)} time(s) in this ledger"],
                              [t.row for t in ts], {"payee": name[k]}))

    # 8. Payees sharing a bank account with an employee, or with each other.
    if employees:
        emp_acc = {k: e for e in employees if (k := _account_key(e["account"]))}
        for k, ts in by_payee.items():
            hits = [t for t in ts if _account_key(t.account) in emp_acc]
            if hits:
                e = emp_acc[_account_key(hits[0].account)]
                out.append(_f(f"employee_account:{k}", f"Payee {name[k]} is paid into employee {e['name']}'s bank account",
                              "P1", 97, [f"Account {hits[0].account} belongs to employee {e['name']}"
                                         + (f" ({e['id']})" if e.get("id") else ""),
                                         f"{len(hits)} payment(s) totalling {_money(sum(t.amount for t in hits))}"],
                              [t.row for t in hits], {"payee": name[k], "employee": e["name"], "account": hits[0].account}))
    acc_payees = defaultdict(set)
    for t in pays:
        if _account_key(t.account):
            acc_payees[_account_key(t.account)].add(_payee_key(t.payee))
    for key, ks in acc_payees.items():
        if len(ks) > 1:
            same = [t for t in pays if _account_key(t.account) == key]
            acc, rows = same[0].account, [t.row for t in same]
            out.append(_f(f"shared_account:{acc}", f"{len(ks)} different payees are paid into the same bank account",
                          "P2", 80, [f"Account {acc}: " + ", ".join(sorted(name[k] for k in ks)),
                                     "Separate suppliers rarely share a bank account"], rows, {"account": acc}))

    out.sort(key=lambda f: (["P1", "P2", "P3", "P4"].index(f["tier"]), -f["score"], f["title"]))
    summary = {"transactions": len(txns), "payments": len(pays), "payees": len(by_payee),
               "total_paid": round(sum(t.amount for t in pays), 2),
               "first": min((t.date for t in txns if t.date), default=None),
               "last": max((t.date for t in txns if t.date), default=None), "benford": bf}
    return out, summary
