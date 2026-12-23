"""Elucetic end-to-end lab driver — runs INSIDE the api container.

Reads targets from /tmp/targets.txt ("label=IP" lines; IPs are used because the
scanner tools cannot resolve Docker-internal names), then drives the real HTTP
API exactly as an operator would: create an engagement scoped to the targets,
run a scan, pull findings, launch the Metasploit/ZAP verification actions, and
print the verdicts. `lab/run.py` copies this in and executes it; it is not meant
to be run by hand on the host.
"""
import argparse, json, re, sys, time, urllib.request, urllib.error

BASE = "http://localhost:8765"

# Scan profiles. "full" exercises every engine; "fast" is the quick subset that
# still surfaces the Heartbleed TLS flaw (sslyze) and the DVWA web issues
# (httpx), so both exploit-verification paths are covered in a few minutes.
PROFILES = {
    "full": ["subfinder", "dnsx", "nmap", "httpx", "katana", "sslyze", "gowitness", "nuclei", "ffuf"],
    "fast": ["nmap", "httpx", "sslyze"],
}


def log(*a):
    print(*a)
    sys.stdout.flush()


def load_targets():
    targets = {}
    for line in open("/tmp/targets.txt"):
        line = line.strip()
        if "=" in line:
            k, v = line.split("=", 1)
            v = v.strip()
            if v:
                targets[k.strip()] = v
    return targets


def make_api(token):
    def api(method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            BASE + path, data=data, method=method,
            headers={"X-Elucetic-Token": token, "Content-Type": "application/json"})
        try:
            r = urllib.request.urlopen(req, timeout=60)
            return r.status, json.loads(r.read().decode("utf-8", "replace") or "null")
        except urllib.error.HTTPError as e:
            b = e.read().decode("utf-8", "replace")
            try:
                return e.code, json.loads(b or "null")
            except Exception:
                return e.code, {"raw": b[:300]}
    return api


def run_scan(api, engines, ip, label):
    log(f"\n===== SCAN: {label} ({ip}) =====")
    opts = {"httpx": {"ports": "80,443,3000,8080,8443"},
            "nuclei": {"rate_limit": 120}, "ffuf": {"threads": 40}}
    st, r = api("POST", "/api/scans",
                {"target": ip, "engines": engines, "options": opts, "acknowledge_intrusive": True})
    if st != 201:
        log(f"  submit failed {st}: {r}")
        return None
    sid = r["id"]
    log(f"  scan id {sid}")
    t0 = time.time()
    while True:
        time.sleep(12)
        _, sc = api("GET", f"/api/scans/{sid}")
        runs = sc.get("runs", [])
        done = sum(1 for x in runs if x.get("status") in ("completed", "failed", "skipped", "interrupted"))
        log(f"  [{int(time.time() - t0)}s] {sc.get('status')} {sc.get('progress')}% engines={done}/{len(runs)}")
        if sc.get("status") not in ("queued", "running"):
            break
        if time.time() - t0 > 1600:
            log("  TIMEOUT")
            break
    _, sc = api("GET", f"/api/scans/{sid}")
    log("  per-engine:")
    for x in sc.get("runs", []):
        log(f"    {x.get('engine'):10} {x.get('status'):11} findings={x.get('finding_count', '?')} "
            f"{('- ' + x['error'][:70]) if x.get('error') else ''}")
    _, fs = api("GET", f"/api/findings?scan_id={sid}&limit=500")
    items = fs if isinstance(fs, list) else fs.get("items", [])
    bysev = {}
    for f in items:
        bysev[f.get("severity", "?")] = bysev.get(f.get("severity", "?"), 0) + 1
    log(f"  FINDINGS total={len(items)} by_severity={bysev}")
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for f in sorted(items, key=lambda z: order.get(z.get("severity"), 9))[:30]:
        log(f"    [{f.get('severity'):8}] {f.get('engine'):9} {str(f.get('title'))[:72]}")
    return sid


def exploit(api, sid, label, want):
    log(f"\n===== EXPLOIT / VERIFY: {label} =====")
    _, plan = api("GET", f"/api/exploit/plan?scan_id={sid}")
    rows = plan.get("plan", [])
    log(f"  plan rows={len(rows)} executable={plan.get('executable')}")
    launched = []
    for row in rows:
        for i, sg in enumerate(row.get("suggestions", [])):
            if sg["tool"] in want and len(launched) < 6:
                st, r = api("POST", "/api/exploit/launch",
                            {"finding_id": row["finding_id"], "suggestion_index": i,
                             "acknowledge_intrusive": True})
                log(f"  launch {sg['tool']}/{sg['action'][:40]} on #{row['finding_id']} "
                    f"[{row.get('severity')}] -> {st}")
                if st == 201:
                    launched.append(r["id"])
    if not launched:
        log("  (nothing launchable)")
        return
    t0 = time.time()
    while time.time() - t0 < 1200:
        time.sleep(15)
        _, runs = api("GET", f"/api/exploit/runs?scan_id={sid}")
        act = [x for x in runs if x["status"] in ("queued", "running")]
        log(f"  [{int(time.time() - t0)}s] exploit active={len(act)}/{len(runs)}")
        if not act:
            break
    _, runs = api("GET", f"/api/exploit/runs?scan_id={sid}")
    for x in runs:
        log(f"  RESULT {x['tool']:10} {x['action'][:36]:36} status={x['status']:10} verdict={x.get('verdict') or '-'}")
        if x.get("output"):
            log("     evidence: " + str(x["output"])[:260].replace(chr(10), " | "))
        if x.get("error"):
            log("     error: " + str(x["error"])[:160])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", choices=sorted(PROFILES), default="full")
    args = ap.parse_args()
    engines = PROFILES[args.profile]

    targets = load_targets()
    log(f"ELUCETIC LAB TEST {time.strftime('%H:%M:%S')}  profile={args.profile}  engines={engines}")
    log(f"targets: {targets}")

    html = urllib.request.urlopen(BASE + "/", timeout=30).read().decode("utf-8", "replace")
    token = re.search(r'name="elucetic-token" content="([^"]+)"', html).group(1)
    api = make_api(token)

    scope = list(targets.values())
    st, r = api("POST", "/api/engagements",
                {"client_name": "Local Lab Self-Test",
                 "authorized_by": "User-directed lab (disposable containers)", "scope": scope})
    log(f"engagement -> {st} id={r.get('id') if isinstance(r, dict) else r} scope={scope}")

    sids = {label: run_scan(api, engines, ip, label) for label, ip in targets.items()}
    for label, sid in sids.items():
        if sid:
            exploit(api, sid, label, want={"zap", "metasploit"})
    log(f"\nELUCETIC LAB TEST DONE {time.strftime('%H:%M:%S')}")


main()
