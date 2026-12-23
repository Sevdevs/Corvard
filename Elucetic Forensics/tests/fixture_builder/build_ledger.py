"""Synthetic but realistic supplier-payment ledger with planted fraud, for testing
Elucetic's fraud tests. Deterministic (seeded). South African formatting:
dd/mm/yyyy dates, amounts like 'R 12 345,67', space thousands separators.

Legitimate payments: 60 suppliers, ~1 200 weekday payments over a year,
log-normal amounts with cents (Benford-conforming), invoice numbers with gaps.
Planted (and only these should be flagged):
  KALAHARI OFFICE SUPPLIES  same invoice INV-20419 paid twice            -> duplicate (P1)
  METRO CLEANING SERVICES   identical amount twice in 9 days, new refs     -> possible duplicate (P2)
  RAPID FLEET SERVICES      3 payments just under R50 000 within 10 days  -> split (P1)
  NKOSI CONSULTING          fictitious vendor: consecutive invoices, round
                            amounts, a weekend payment, paid into employee
                            Thabo Nkosi's account                          -> P1 + P3s
  APEX TRADING / APEX TRADERS CC  share one bank account                   -> P2
  ZENITH IMPORTS            one very large first payment                   -> P3
"""

import csv
import datetime as dt
import math
import random
import sys
from pathlib import Path

out = Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
rng = random.Random(20261213)
words = ["Bushveld", "Karoo", "Highveld", "Cape", "Lowveld", "Drakensberg", "Garden Route", "Limpopo", "Umhlanga",
         "Mpumalanga", "Waterberg", "Kalahari Sands", "Namaqua", "Tugela", "Vaal", "Zambezi"]
trades = ["Engineering", "Printing", "IT Solutions", "Catering", "Security", "Logistics", "Electrical", "Plumbing",
          "Stationers", "Consulting Engineers", "Medical Supplies", "Signage", "Couriers", "Hardware", "Labs"]
suppliers = []
seen = set()
while len(suppliers) < 60:
    name = f"{rng.choice(words)} {rng.choice(trades)} (Pty) Ltd".upper()
    if name in seen:
        continue
    seen.add(name)
    suppliers.append({"name": name, "acc": str(rng.randint(10**9, 10**10 - 1)), "inv": rng.randint(1000, 90000),
                      "mu": rng.uniform(7.5, 10.5)})
clerks = ["S. Dlamini", "J. van Wyk", "P. Naidoo"]
start = dt.date(2026, 1, 5)
rows = []


def weekday(d):
    while d.weekday() >= 5:
        d += dt.timedelta(days=1)
    return d


def zar(x):
    whole, cents = f"{x:,.2f}".split(".")
    return "R " + whole.replace(",", " ") + "," + cents


for i in range(1200):
    s = rng.choice(suppliers)
    d = weekday(start + dt.timedelta(days=rng.randint(0, 345)))
    amt = round(math.exp(rng.gauss(s["mu"], 0.9)), 2)
    if amt % 1000 == 0:
        amt += 0.37
    s["inv"] += rng.randint(3, 40)  # real suppliers invoice other customers in between
    rows.append([d, amt, s["name"], s["acc"], f"INV-{s['inv']}", "Goods / services as invoiced", rng.choice(clerks)])

# planted
k = {"name": "KALAHARI OFFICE SUPPLIES (PTY) LTD", "acc": "6203114877"}
rows += [[dt.date(2026, 3, 10), 18_430.55, k["name"], k["acc"], "INV-20419", "Office furniture", "J. van Wyk"],
         [dt.date(2026, 3, 12), 18_430.55, k["name"], k["acc"], "INV-20419", "Office furniture", "P. Naidoo"],
         [dt.date(2026, 6, 2), 2_310.10, k["name"], k["acc"], "INV-20571", "Paper", "S. Dlamini"]]
m = {"name": "METRO CLEANING SERVICES CC", "acc": "4087731150"}
rows += [[dt.date(2026, 5, 4), 7_845.20, m["name"], m["acc"], "MCS-3321", "Monthly cleaning", "S. Dlamini"],
         [dt.date(2026, 5, 13), 7_845.20, m["name"], m["acc"], "MCS-3348", "Monthly cleaning", "S. Dlamini"],
         [dt.date(2026, 7, 3), 8_102.75, m["name"], m["acc"], "MCS-3502", "Monthly cleaning", "S. Dlamini"]]
r = {"name": "RAPID FLEET SERVICES (PTY) LTD", "acc": "1209938471"}
rows += [[dt.date(2026, 8, 3), 49_500.00, r["name"], r["acc"], "RF-77120", "Fleet repairs", "J. van Wyk"],
         [dt.date(2026, 8, 6), 48_900.00, r["name"], r["acc"], "RF-77135", "Fleet repairs", "J. van Wyk"],
         [dt.date(2026, 8, 12), 49_750.00, r["name"], r["acc"], "RF-77161", "Fleet repairs", "J. van Wyk"]]
employee_acc = "1544082291"
n = {"name": "NKOSI CONSULTING", "acc": employee_acc}
rows += [[dt.date(2026, 2, 16), 25_000.00, n["name"], n["acc"], "NC-1001", "Advisory services", "P. Naidoo"],
         [dt.date(2026, 4, 18), 30_000.00, n["name"], n["acc"], "NC-1002", "Advisory services", "P. Naidoo"],  # Saturday
         [dt.date(2026, 6, 15), 25_000.00, n["name"], n["acc"], "NC-1003", "Advisory services", "P. Naidoo"],
         [dt.date(2026, 9, 14), 40_000.00, n["name"], n["acc"], "NC-1004", "Advisory services", "P. Naidoo"]]
rows += [[dt.date(2026, 3, 23), 12_450.80, "APEX TRADING", "7712093345", "AT-5531", "Hardware", "S. Dlamini"],
         [dt.date(2026, 9, 7), 9_870.15, "APEX TRADERS CC", "7712093345", "ATC-118", "Hardware", "J. van Wyk"]]
rows += [[dt.date(2026, 10, 19), 480_000.00, "ZENITH IMPORTS", "3302218876", "ZI-0001", "Imported equipment", "P. Naidoo"]]
assert dt.date(2026, 4, 18).weekday() == 5

rows.sort(key=lambda x: x[0])
with open(out / "supplier-payments-2026.csv", "w", newline="", encoding="utf-8") as fh:
    w = csv.writer(fh)
    w.writerow(["Payment Date", "Supplier", "Supplier Bank Account", "Invoice No", "Description", "Amount (ZAR)", "Captured By"])
    for d, amt, name, acc, ref, desc, clerk in rows:
        w.writerow([d.strftime("%d/%m/%Y"), name, acc[:4] + " " + acc[4:], ref, desc, zar(amt), clerk])

with open(out / "employees.csv", "w", newline="", encoding="utf-8") as fh:
    w = csv.writer(fh)
    w.writerow(["Staff Number", "Full Name", "Salary Account"])
    w.writerow(["E1043", "Thabo Nkosi", employee_acc])
    w.writerow(["E1001", "Sipho Dlamini", "1188822214"])
    w.writerow(["E1002", "Johan van Wyk", "2299911100"])

# A fabricated ledger: amounts invented by hand, so not Benford-distributed.
with open(out / "fabricated-claims.csv", "w", newline="", encoding="utf-8") as fh:
    w = csv.writer(fh)
    w.writerow(["Date", "Claimant", "Amount"])
    for i in range(400):
        d = weekday(start + dt.timedelta(days=i % 300))
        w.writerow([d.isoformat(), f"CLAIMANT {i % 70:03d}", f"{rng.uniform(4000, 9999):.2f}"])
print(len(rows), "payments written to", out)
