"""Elucetic lab assertions — runs INSIDE the api container after driver.py.

Turns the demo into a regression test: it re-reads the live API and asserts the
things that make Elucetic Elucetic — threat-intel loaded, the audit chain sealed and
intact, the Heartbleed finding ranked P1 with exploit-confirmed + KEV + EPSS
reasons, evidence recorded and tamper-evident, and the report's chain anchor
verifying. Exits 0 when every check passes, 1 otherwise, so `lab/run.py` (and
CI, if wired to a live stack) can gate on it.
"""
import json, re, sys, time, urllib.request

BASE = "http://localhost:8765"

html = urllib.request.urlopen(BASE + "/", timeout=30).read().decode()
TOKEN = re.search(r'name="elucetic-token" content="([^"]+)"', html).group(1)


def api(m, p, body=None, raw=False):
    req = urllib.request.Request(
        BASE + p, data=json.dumps(body).encode() if body is not None else None, method=m,
        headers={"X-Elucetic-Token": TOKEN, "Content-Type": "application/json"})
    r = urllib.request.urlopen(req, timeout=120)
    b = r.read().decode("utf-8", "replace")
    return b if raw else json.loads(b or "null")


ok = True


def check(label, cond, detail=""):
    global ok
    ok &= bool(cond)
    print(f"  [{'PASS' if cond else 'FAIL'}] {label}{(' - ' + detail) if detail else ''}")


targets = dict(l.strip().split("=", 1) for l in open("/tmp/targets.txt") if "=" in l)
HB = targets.get("heartbleed")

print("== ELUCETIC LAB CHECK ==")

# Version is asserted against the build, not a hard-coded string, so this check
# keeps passing as the product version moves forward. The app lives at /app in
# the image; read its VERSION file, falling back to importing the package.
def _expected_version():
    try:
        v = open("/app/VERSION").read().strip()
        if v:
            return v
    except Exception:
        pass
    try:
        sys.path.insert(0, "/app")
        import elucetic
        return elucetic.__version__
    except Exception:
        return None

expected_version = _expected_version()
h = api("GET", "/api/system/health")
if expected_version:
    check("API version matches build", h["version"] == expected_version,
          f"{h['version']} (expected {expected_version})")
else:
    check("API reports a version", bool(h.get("version")), f"{h.get('version')} (build version unknown)")

st = api("GET", "/api/intel/status")
for i in range(12):
    if st["sources"]["kev"]["last_success_at"] and st["sources"]["epss"]["last_success_at"]:
        break
    if i == 0:
        print("  (intel not loaded yet; requesting refresh)")
        api("POST", "/api/intel/refresh")
    time.sleep(10)
    st = api("GET", "/api/intel/status")
k, e = st["sources"]["kev"], st["sources"]["epss"]
check("CISA KEV loaded", k["last_success_at"] and k["entries"] > 1000,
      f"{k['entries']} CVEs, catalog {k['version']}, err={str(k['last_error'])[:80]!r}")
check("FIRST EPSS loaded", e["last_success_at"] is not None,
      f"{st['finding_cves_scored']}/{st['finding_cves']} finding CVEs scored, "
      f"{st['finding_cves_in_kev']} in KEV, err={str(e['last_error'])[:80]!r}")

api("POST", "/api/integrity/seal")
g = api("GET", "/api/integrity")
check("Audit chain intact", g["ok"] and g["pending"] == 0,
      f"{g['entries']} sealed, pending={g['pending']}, problems={g['problem_count']}, key {g['key_fingerprint']}")

pr = api("GET", "/api/priorities?limit=8")
print(f"  priorities (latest scan per target): {pr['counts']}  total={pr['total']}")
for f in pr["items"][:8]:
    p = f["priority"]
    print(f"    {p['tier']} {p['score']:>3}  {f['title'][:46]:46}  {f['target'][:18]:18}  | {p['reasons'][0][:90]}")

scans = [s for s in api("GET", "/api/scans?limit=100")
         if s["target"] == HB and s["status"] in ("completed", "partial")]
hbscan = scans[0] if scans else None
check("Heartbleed scan found", hbscan, hbscan and hbscan["id"])
if hbscan:
    rows = api("GET", f"/api/findings?scan_id={hbscan['id']}")
    hb = next((f for f in rows if "CVE-2014-0160" in (f.get("cve") or "")), None)
    if hb and hb["priority"]:
        p = hb["priority"]
        check("Heartbleed ranked P1", p["tier"] == "P1", f"score {p['score']}")
        check("  reason: exploit confirmed by Elucetic", p["signals"]["exploit_confirmed"])
        check("  reason: CISA KEV", p["signals"]["kev"])
        check("  reason: EPSS", p["signals"]["epss"] is not None, f"EPSS {p['signals']['epss']}")
        for r in p["reasons"]:
            print(f"      - {r}")
    else:
        check("Heartbleed finding has a priority", False)
    ev = api("GET", f"/api/scans/{hbscan['id']}/evidence")
    check("Scan evidence recorded + intact", ev.get("recorded") and ev.get("ok") and ev.get("sealed"),
          f"{ev.get('files')} files, manifest {str(ev.get('manifest_sha256'))[:16]}...")
    rep = api("GET", f"/api/scans/{hbscan['id']}/report?format=html", raw=True)
    m = re.search(r"entry #(\d+) · ([0-9a-f]{64})", rep)
    check("Report has Fix first + Evidence integrity", "Fix first" in rep and "Evidence integrity" in rep)
    check("Report prints chain anchor", m, m and f"#{m.group(1)} {m.group(2)[:16]}...")
    if m:
        a = api("POST", "/api/integrity/anchor", {"seq": int(m.group(1)), "hash": m.group(2)})
        check("Report anchor verifies", a["match"], a["detail"])

runs = [r for r in api("GET", "/api/exploit/runs") if r["status"] == "completed"]
if runs:
    ev = api("GET", f"/api/exploit/runs/{runs[0]['id']}/evidence")
    check("Exploit evidence recorded + intact", ev.get("recorded") and ev.get("ok"),
          f"{runs[0]['tool']}: {ev.get('files')} files")

print("LAB CHECK " + ("PASS" if ok else "FAIL"))
sys.exit(0 if ok else 1)
