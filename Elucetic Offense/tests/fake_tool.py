#!/usr/bin/env python3
"""Stand-in for nmap/subfinder/httpx/nuclei/ffuf in tests. Behaviour is chosen
by the name it is invoked as; output formats mirror the real tools'."""

import json
import os
import sys
import time
from pathlib import Path

tool = Path(sys.argv[0]).name.replace(".exe", "")
args = sys.argv[1:]


def arg(flag, default=None):
    return args[args.index(flag) + 1] if flag in args else default


def all_args(flag):
    return [args[i + 1] for i, a in enumerate(args) if a == flag]


VERSIONS = {
    "nmap": "Nmap version 7.95 ( https://nmap.org )",
    "subfinder": "[INF] Current Version: v2.6.6",
    "httpx": "[INF] Current Version: v1.6.9",
    "nuclei": "[INF] Nuclei Engine Version: v3.3.5",
    "ffuf": "ffuf version: 2.1.0-dev",
    "dnsx": "[INF] Current Version: v1.2.1",
    "katana": "[INF] Current Version: v1.1.0",
    "sslyze": "usage: sslyze [options] - sslyze version 5.2.0",
    "gowitness": "gowitness: v3.0.5",
    "msfconsole": "Framework Version: 6.4.0-dev",
    "zap.sh": "ZAP 2.15.0",
    "zap": "ZAP 2.15.0",
    "whatweb": "WhatWeb version 0.5.5 (https://www.morningstarsecurity.com/research/whatweb)",
    "nikto": "Nikto main 2.5.0\nNikto databases 2.5.0",
    "wafw00f": "wafw00f : 2.2.0",
}
# Version probes differ by tool: most use -version, sslyze uses --help,
# gowitness uses `version`.
_VERSION_INVOCATIONS = (["-version"], ["--version"], ["-V"], ["-Version"], ["--help"], ["version"])
if args in _VERSION_INVOCATIONS:
    print(VERSIONS[tool])
    sys.exit(0)

# Record the invocation so tests can assert on command lines.
log = os.environ.get("FAKE_TOOL_LOG")
if log and args:
    with open(log, "a", encoding="utf-8") as f:
        f.write(json.dumps({"tool": tool, "args": args}) + "\n")

slow = float(os.environ.get("FAKE_SLOW", "0"))

if tool == "nmap":
    for pct in (12.5, 48.0, 97.1):
        print(f"\x1b[1mConnect Scan Timing: About {pct:.2f}% done; ETC: 12:00 (0:00:10 remaining)\x1b[0m", flush=True)
        time.sleep(0.05 + slow)
    print("Service scan Timing: About 50.00% done; ETC: 12:01", flush=True)
    if os.environ.get("FAKE_NMAP_FILTERED"):
        # What an unreachable host looks like: every port silently dropped.
        Path(arg("-oX")).write_text(
            """<?xml version="1.0"?><nmaprun><scaninfo type="syn" protocol="tcp" numservices="1000"/>
<host><address addr="44.228.249.3" addrtype="ipv4"/><ports><extraports state="filtered" count="1000"/></ports></host></nmaprun>""",
            encoding="utf-8")
        sys.exit(0)
    Path(arg("-oX")).write_text(
        """<?xml version="1.0"?><nmaprun><host><address addr="10.0.0.5" addrtype="ipv4"/>
<hostnames><hostname name="target.test"/></hostnames><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6"/></port>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.24.0"/></port>
<port protocol="tcp" portid="6379"><state state="open"/><service name="redis"/></port>
<port protocol="tcp" portid="8081"><state state="closed"/><service name="blackice-icecap"/></port>
</ports></host></nmaprun>""",
        encoding="utf-8",
    )
elif tool == "subfinder":
    rows = [{"host": h, "input": arg("-d"), "source": "crtsh"} for h in ("www.target.test", "api.target.test", "www.target.test")]
    with open(arg("-o"), "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
            print(json.dumps(r), flush=True)
elif tool == "httpx":
    host = arg("-u")
    if os.environ.get("FAKE_HTTPX_EMPTY"):
        Path(arg("-o")).write_text("", encoding="utf-8")
        sys.exit(0)
    rows = [
        {"url": f"https://{host}", "status_code": 200, "title": "Target Home", "webserver": "nginx", "tech": ["Nginx", "PHP"]},
        {"url": f"http://{host}", "status_code": 301, "title": "", "webserver": "nginx", "tech": []},
    ]
    with open(arg("-o"), "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
            print(json.dumps(r), flush=True)
elif tool == "nuclei":
    for pct in (10, 60, 100):
        print(json.dumps({"percent": str(pct), "requests": str(pct * 10), "total": "1000", "matched": "1"}), file=sys.stderr, flush=True)
        time.sleep(0.05 + slow)
    targets = all_args("-u")
    if not targets and "-l" in args:
        targets = Path(arg("-l")).read_text().split()
    url = targets[0]
    rows = [
        {"template-id": "CVE-2021-41773", "info": {"name": "Apache Path Traversal", "severity": "critical",
         "description": "Path traversal.", "reference": ["https://nvd.nist.gov/vuln/detail/CVE-2021-41773"],
         "classification": {"cve-id": ["cve-2021-41773"], "cvss-score": 9.8}, "tags": ["cve", "apache"]},
         "matched-at": f"{url}/cgi-bin/.%2e/etc/passwd", "host": url, "curl-command": "curl -X GET ..."},
        {"template-id": "tech-detect", "matcher-name": "nginx", "info": {"name": "Wappalyzer Technology Detection", "severity": "info"},
         "matched-at": url, "host": url},
    ]
    with open(arg("-o"), "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
elif tool == "ffuf":
    roots = Path(arg("-w").split(":")[0]).read_text().split()
    for done in (25, 50, 100):
        sys.stderr.write(f"\r:: Progress: [{done}/100] :: Job [1/1] :: 300 req/sec :: Duration: [0:00:01] :: Errors: 0 ::")
        sys.stderr.flush()
        time.sleep(0.05 + slow)
    base = roots[0]
    Path(arg("-o")).write_text(json.dumps({"results": [
        {"input": {"FUZZ": ".git/HEAD"}, "status": 200, "length": 23, "words": 2, "url": f"{base}/.git/HEAD"},
        {"input": {"FUZZ": "admin"}, "status": 403, "length": 150, "words": 10, "url": f"{base}/admin"},
        {"input": {"FUZZ": "about"}, "status": 200, "length": 900, "words": 120, "url": f"{base}/about"},
        {"input": {"FUZZ": ".env"}, "status": 301, "length": 0, "words": 1, "url": f"{base}/.env", "redirectlocation": "http://localhost/.env/"},
    ]}), encoding="utf-8")
elif tool == "dnsx":
    hosts = Path(arg("-l")).read_text().split()
    with open(arg("-o"), "w", encoding="utf-8") as f:
        for h in hosts:
            rec = {"host": h, "a": ["203.0.113.10"], "status_code": "NOERROR"}
            f.write(json.dumps(rec) + "\n")
            print(json.dumps(rec), flush=True)
elif tool == "katana":
    base = all_args("-u")[0].rstrip("/")
    rows = [{"request": {"method": "GET", "endpoint": f"{base}/"}},
            {"request": {"method": "GET", "endpoint": f"{base}/login"}},
            {"request": {"method": "GET", "endpoint": f"{base}/search?q=1"}}]
    with open(arg("-o"), "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
            print(json.dumps(r), flush=True)
elif tool == "sslyze":
    if os.environ.get("ELUCETIC_FAKE_SSLYZE") == "clean_noncompliant":
        # A healthy server with nothing to flag. Real sslyze still exits 1
        # here because the server isn't compliant with its default policy.
        data = {"server_scan_results": [{"server_location": {"hostname": "target.test", "port": 443},
            "scan_result": {
                "certificate_info": {"result": {"certificate_deployments": [
                    {"path_validation_results": [{"was_validation_successful": True}],
                     "received_certificate_chain": [{"not_valid_after": "2099-01-01T00:00:00Z"}]}]}},
                "robot": {"result": {"robot_result": "NOT_VULNERABLE_NO_ORACLE"}},
            }}]}
        Path(arg("--json_out")).write_text(json.dumps(data), encoding="utf-8")
        sys.exit(1)
    data = {"server_scan_results": [{"server_location": {"hostname": "target.test", "port": 443},
        "scan_result": {
            "tls_1_0_cipher_suites": {"result": {"accepted_cipher_suites": [{"cipher_suite": {"name": "TLS_RSA"}}]}},
            "ssl_3_0_cipher_suites": {"result": {"accepted_cipher_suites": []}},
            "certificate_info": {"result": {"certificate_deployments": [
                {"path_validation_results": [{"was_validation_successful": False}],
                 "leaf_certificate_subject_matches_hostname": True}]}},
            "heartbleed": {"result": {"is_vulnerable_to_heartbleed": True}},
            "robot": {"result": {"robot_result": "NOT_VULNERABLE_NO_ORACLE"}},
        }}]}
    Path(arg("--json_out")).write_text(json.dumps(data), encoding="utf-8")
elif tool == "gowitness":
    shots = Path(arg("--screenshot-path"))
    shots.mkdir(parents=True, exist_ok=True)
    (shots / "http-target.test.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    (shots / "https-target.test.png").write_bytes(b"\x89PNG\r\n\x1a\n")
elif tool == "msfconsole":
    rc = arg("-r")
    out = arg("-o")
    script = Path(rc).read_text(encoding="utf-8") if rc and Path(rc).is_file() else ""
    if "search " in script:
        text = "Matching Modules\n----------------\n   auxiliary/scanner/ssl/openssl_heartbleed\n"
    elif "heartbleed" in script:
        text = "[+] 10.0.0.1:443      - Heartbeat response, 65535 bytes\n[+] Host is VULNERABLE\n"
    else:
        text = "[*] Scanned 1 of 1 hosts\n[*] Auxiliary module execution completed\n"
    if out:
        Path(out).write_text(text, encoding="utf-8")
    print(text)
elif tool == "whatweb":
    out = None
    for a in args:
        if a.startswith("--log-json="):
            out = a.split("=", 1)[1]
    targets = [a for a in args if a.startswith("http")]
    base = targets[0] if targets else "https://target.test"
    data = [{
        "target": base, "http_status": 200,
        "plugins": {
            "HTTPServer": {"string": ["nginx/1.24.0"]},
            "nginx": {"version": ["1.24.0"]},
            "PHP": {"version": ["8.1.2"]},
            "X-Powered-By": {"string": ["PHP/8.1.2"], "version": ["8.1.2"]},
            "jQuery": {"version": ["1.7.2"]},
            "Title": {"string": ["Target Home"]},
        },
    }]
    if out:
        Path(out).write_text(json.dumps(data), encoding="utf-8")
elif tool == "nikto":
    out = arg("-output")
    data = {
        "host": "target.test", "ip": "10.0.0.5", "port": "443",
        "banner": "nginx/1.24.0",
        "vulnerabilities": [
            {"id": "999103", "method": "GET", "url": "/",
             "msg": "The anti-clickjacking X-Frame-Options header is not present."},
            {"id": "001632", "method": "GET", "url": "/admin/",
             "msg": "Default account found for 'admin' (ID 'admin', PW 'admin'). Shell access possible.",
             "references": "https://example.test/CVE-2017-0001"},
            {"id": "000577", "method": "GET", "url": "/backup.sql",
             "msg": "/backup.sql: Potentially interesting backup/database file found."},
        ],
    }
    if out:
        Path(out).write_text(json.dumps(data), encoding="utf-8")
    print("+ 3 item(s) reported", flush=True)
elif tool == "wafw00f":
    out = arg("-o")
    targets = [a for a in args if a.startswith("http")]
    base = targets[0] if targets else "https://target.test"
    data = [{"url": base, "detected": True, "firewall": "Cloudflare", "manufacturer": "Cloudflare Inc."}]
    if os.environ.get("FAKE_WAFW00F_NONE"):
        data = [{"url": base, "detected": False, "firewall": "None", "manufacturer": "None"}]
    if out:
        Path(out).write_text(json.dumps(data), encoding="utf-8")
elif tool in ("zap.sh", "zap"):
    report = arg("-quickout")
    if report:
        Path(report).write_text(
            "<?xml version='1.0'?><OWASPZAPReport>"
            "<site name='target.test'>"
            "<alerts><alertitem><alert>SQL Injection</alert>"
            "<riskcode>3</riskcode><riskdesc>High (Medium)</riskdesc></alertitem>"
            "</alerts></site></OWASPZAPReport>",
            encoding="utf-8",
        )
    print("Active scan complete")
sys.exit(0)
