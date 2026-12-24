# Elucetic 2.0

[![CI](https://github.com/Sevdevs/Elucetic/actions/workflows/ci.yml/badge.svg)](https://github.com/Sevdevs/Elucetic/actions/workflows/ci.yml)

Elucetic is a local, scope-gated security assessment platform. It drives a set of
open-source tools from one GUI, organised into the way an engagement actually
runs — **Recon & Scan → Exploit → Report** — and records the authorisation
behind every action. It's built for a team that does authorised penetration
testing for client companies: every target is bound to a signed engagement.

Version 2.17.0, build 26.12.24.2.

## Quick start

Install Docker, then from the repo:

```bash
./elucetic.sh start        # macOS / Linux / WSL
Elucetic.bat start         # Windows (or just double-click Elucetic.bat)
```

That builds the stack, waits until the API is healthy, and opens the UI at
`http://127.0.0.1:8765`. Other commands: `stop`, `status`, `logs`, `update`.
Add `--exploit-tools` to `start` to bake in Metasploit + OWASP ZAP for the
exploit-verification actions (a larger first build).

See the whole pipeline prove itself end to end against disposable vulnerable
targets:

```bash
./elucetic.sh lab --profile fast     # or: python lab/run.py --profile fast
```

It scans a Heartbleed server and DVWA, confirms the Heartbleed exploit live with
Metasploit, and asserts the result. See [`lab/`](lab/) for details.

## What it runs

**Recon & Scan** (twelve tools, three stages):

| Stage | Tool | Job |
|---|---|---|
| 1 | **subfinder** | Passive subdomain discovery (no traffic to the target) |
| 1 | **Nmap** | Open ports and service/version detection |
| 1 | **httpx** | Live web services, titles, servers, technologies |
| 2 | **dnsx** | Resolves subfinder's subdomains — live hosts vs dead DNS |
| 2 | **katana** | Crawls the live site (links + JS) so later tools see real pages |
| 2 | **sslyze** | TLS protocols, cipher strength, certificate validity |
| 2 | **WhatWeb** | Web stack fingerprint (server, framework, CMS, libraries) and version disclosure |
| 2 | **wafw00f** | Detects a web application firewall or reverse proxy in front of the site |
| 2 | **gowitness** | Screenshots of each live web service |
| 3 | **Nuclei** | Vulnerability templates (CVEs, misconfig, exposures) |
| 3 | **ffuf** | Hidden paths, admin panels, exposed files |
| 3 | **Nikto** | Web server scan: dangerous files, outdated software, revealing config |

Stage 3 tests every URL **katana** crawled, not just the home page — that's
where parameterised checks (injection, XSS, open redirect) find things.

**Exploit** — operator-driven. Elucetic suggests which tool and module fits a
confirmed, in-scope finding (e.g. Heartbleed → a Metasploit module, an admin
panel → a ZAP active scan); you review and launch it yourself. **Nothing is
exploited automatically.** Launching (ZAP + Metasploit) is wired up in the next
drop; this build shows the worklist it will drive.

**Report** — generate a client-ready report from any completed scan: a
self-contained HTML page (open in a tab, print to PDF) and an editable Word
document, each with an executive summary, findings worst-first with evidence
and references, and appendices for assets and screenshots.

## Architecture

```
Browser UI ──► FastAPI (127.0.0.1:8765) ──► PostgreSQL (scans, findings, audit)
                     │
                     └──► Redis queue ──► Celery worker ──► tool processes
```

Each tool runs as a supervised process with streamed progress, a hard time
limit and a clean stop. Live UI updates over server-sent events.

## Requirements

- **Docker** (Desktop on Windows/macOS). That's it — the scanner tools live
  inside the image, so the host needs no Python, Nmap or install step.

After `start`, record an authorisation and scope in **Engagements**: scans and
exploit actions are blocked until an active engagement covers the target.

### Developer setup (native, without the launcher)

To run the app directly against your own Python instead of the container:

1. Fetch the Go tools and templates (checksums verified):
   ```
   powershell -ExecutionPolicy Bypass -File .\install_tools.ps1
   ```
   (sslyze installs itself into the Python environment on first launch; gowitness
   downloads a headless Chromium the first time it runs.) This path also needs
   **Python 3.12** and **Nmap** on the host.
2. Start Docker Desktop (for PostgreSQL and Redis), then double-click
   **`start_windows.bat`** — it creates the `.venv`, opens the scan worker and
   launches the UI. Shut it down with **`stop_windows.bat`**.

## Safety model

- **Authorisation gate** on both scanning and exploitation: the target is
  checked against active, in-date engagements at submission and again in the
  worker before any tool runs.
- **Exploitation is never autonomous.** Elucetic only suggests; a human launches.
  Nuclei's `dos`/`fuzz`/`intrusive`/`bruteforce` templates stay off unless
  explicitly enabled.
- **Local only.** The server binds to localhost and rejects requests addressed
  to any other host (DNS-rebinding guard). State-changing requests need a
  per-launch token.
- **Tamper-evident audit log** of every scope decision, engagement change,
  scan, exploit and review, sealed into a keyed hash chain (see below).
- **No automatic expansion.** Subdomains found by subfinder/dnsx become Assets
  but are never scanned automatically.

## Exploitability priority

Every open finding gets a priority tier from plain, explainable rules, ranked
by evidence of exploitation rather than severity alone:

| Tier | Meaning | When |
|---|---|---|
| **P1** | Fix now | Elucetic exploited it with Metasploit, or the CVE is in CISA's Known Exploited Vulnerabilities catalog |
| **P2** | Fix soon | Critical or high severity, EPSS ≥ 10%, or verified by an OWASP ZAP active scan |
| **P3** | Plan | Medium severity, or EPSS ≥ 1% |
| **P4** | Track | Everything else still open |

Each finding lists the reasons behind its tier (for example *"CVE-2014-0160 is on
CISA's Known Exploited Vulnerabilities list"*, *"EPSS: 99.999% chance … in the
next 30 days"*). Only Metasploit's proof of exploitation earns P1 on Elucetic's own
evidence: a ZAP active scan that confirms serious alerts at a URL is strong
evidence, but not exploitation, so it is worded and weighted as verification.
Verdicts count for every later sighting of the same issue, kept per tool. Findings triaged as false positive, resolved or accepted risk drop out.
The dashboard's **Fix first** list covers the latest finished scan of each
target, and reports open with the same ranking.

Threat intelligence (CISA KEV and FIRST EPSS) is fetched by the worker and
cached in the database, so ranking keeps working offline. Settings:
`ELUCETIC_INTEL_ENABLED` (default `true`), `ELUCETIC_KEV_URL`, `ELUCETIC_EPSS_URL`
(point both at an internal mirror on an air-gapped network) and
`ELUCETIC_INTEL_MAX_AGE_HOURS` (default 24).

## Tamper-evident evidence

- Every audit event is **sealed** into a hash chain: each link is
  HMAC-SHA256 over its position, the previous link and the event's contents.
  Editing, deleting or re-ordering a sealed event is detected and pinpointed.
- Every file a scan or exploit run produces is **fingerprinted** (SHA-256)
  when it finishes, and the manifest digest is written to the sealed log, so
  editing a file, or editing its recorded hash to match, is detected.
- Reports print the **chain anchor** (entry number and hash) at the moment
  they were generated. Paste it into *Settings → Evidence integrity* later to
  prove nothing recorded up to that report has been rewritten.

The HMAC key lives outside the database in `data/evidence.key` (created on first
run, owner-readable only), or in `ELUCETIC_EVIDENCE_KEY`. Someone with database
access alone cannot forge valid links. **Back up `evidence.key` with your
data**: without it the existing chain can no longer be verified. Someone with
both the key and the database could rebuild the chain from scratch, which is
why the anchors printed in issued reports matter: they would stop matching.

## Versioning

`__version__` carries the product version (2.12.0); the build stamp
(`26.12.11.2`) follows the year.month.day.N scheme and shows in the health endpoint.

## Development

```
pip install -r requirements-dev.txt
python -m pytest tests
```

Tests use SQLite and run Celery tasks inline. Fake tool binaries emit each real
tool's output format, so the whole pipeline (three stages, chaining, reporting,
the exploit plan's scope gate) is tested without network access. Run the suite
on Linux, macOS or WSL (the fakes are POSIX scripts).

The suite (177 tests) runs on every push via GitHub Actions on Python 3.10 and
3.12 — see the badge at the top. For a live end-to-end check against real tools
and targets, use the [`lab/`](lab/).
