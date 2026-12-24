# Changelog

## 2.17.0 (build 26.12.24.2)

- **Offense now runs on a Kali Linux base image.** Its engines pick up tools
  from Kali's curated information-gathering, web and vulnerability sets, so new
  tools can be added without fetching each one by hand. The first build is
  several GB and slow; build with `--build-arg INSTALL_KALI_TOOLS=false` for a
  slim image without them.
- **Three new engines**, each scope-gated, ranked and reported like the rest:
  - **WhatWeb** — identifies the web stack (server, framework, CMS, libraries)
    and flags version disclosure. Informational.
  - **wafw00f** — detects a web application firewall or reverse proxy in front
    of a site. Informational, so you know what other tools test through.
  - **Nikto** — scans a web server for known dangerous files, outdated software
    and revealing configuration. Nikto gives no severity, so findings stay low
    or informational unless the wording clearly points to something exploitable;
    a CVE in a finding is still ranked by threat intelligence as usual.

## 2.16.1 (build 26.12.24.1)

- Every library is installed at the exact version that was tested
  (`requirements.lock`), so a rebuild can't bring in an untested one.

## 2.16.0 (build 26.12.23.1)

- **A client's report no longer lists other clients' assets.** The appendix held
  the newest assets of every engagement; now only this scan's own.
- **Logins never reach findings, reports, exports or tickets.** Nuclei repeats the
  full request, session cookie included; it is taken out, also from older scans.
- **A quick scan no longer hides open issues.** "Fix first" and compliance judge
  each tool's latest results per target, and list an issue once.
- **An engagement's days follow this PC's calendar** instead of UTC, and report
  times state their time zone.
- A PC that was asleep no longer has its running scans marked interrupted.
- One schedule that can't run no longer blocks the others; schedules keep their
  time of day; one held back by the per-client limit retries after 15 minutes.
- A recurring issue opens one Jira or Azure DevOps ticket, not one per scan.
- A tool that was slow to answer once is no longer "not installed" until a restart.
- IPv6 targets work with Nmap, SSLyze and the web tools.
- An exploit action that fails to start ends as failed instead of running forever.
- Scanning `localhost` warns that this is Offense's own container, not the PC.
- The scan total is right beyond 50 scans, forms survive a drag outside them, and
  only web addresses become links.

## 2.15.0 (build 26.12.22.4)

- The folder is now `Elucetic Offense`, with `Elucetic.bat`, `elucetic.sh` and `eluceticctl.py`.

## 2.14.2 (build 26.12.22.3)

- **The platform is now called Elucetic**: the screens, reports and download names.

## 2.14.1 (build 26.12.22.2)

- **One-word names are scanned properly** (`intranet`, `nas`). httpx took such a
  name for a page path and found nothing, so every web tool after it was skipped.
- **A port typed in the target is tested** (`http://host:9000`), also when it
  isn't in the httpx port list.
- **Far fewer false alarms from ffuf.** On a site that refuses every address, or
  answers every address with the same page, made-up paths such as `/.git/HEAD`
  and `/.env` were reported. Elucetic now checks how the site answers addresses
  that don't exist and leaves out results that look the same.

## 2.14.0 (build 26.12.22.1)

A full check of Offense with the real scanners, PostgreSQL and a browser.

- **A scan waiting in the queue is no longer marked interrupted after 5 minutes.**
  It waits as long as it needs. If its place in the queue is lost, it is queued
  again by itself.
- **A scan is no longer marked interrupted while a tool works quietly** for more
  than 5 minutes.
- **Screenshots work again.** gowitness saves JPEG files unless told otherwise and
  Elucetic only looked for PNG, so none ever reached a finding or a report. Scans
  with a login also failed, because gowitness calls its header option
  `--chrome-header`. Screenshots now fit the page in the Word report.
- **Settings in `.env` reach the app.** Notifications (Slack, webhook, email, Jira,
  Azure DevOps), report branding and limits could not be switched on before. A
  logo goes in the new `branding` folder.
- **Triaging an issue removes it from the list** even if older scans saw it too.
  The dashboard counts each issue once.
- **Every finding opens**, also from an older scan.
- **Rescan** keeps the login details and asks again before intrusive templates.
- **Changes tab and Re-test report**: what is new, fixed and still open since the
  previous scan. An issue only counts as fixed if the tool that found it ran again.
- Schedules can be paused (the switch had no clickable area) and deleting one no
  longer shows an error.
- The Exploit page says when Metasploit or ZAP isn't installed and how to add
  them, and shows results without a reload.
- One unusual character in a tool's output no longer loses all of its results,
  and a tool that fails always says why.
- Opening the New scan form a second time no longer mixes in the first form's tools.

## 2.13.4 (build 26.12.14.3)

- Reports without a company logo show the Elucetic "W" in their brand mark,
  instead of an empty purple square.

## 2.13.3 (build 26.12.14.2)

- **CSV exports can't carry spreadsheet formulas.** Much of a finding's text comes
  from the scanned system; a cell starting with `=`, `+`, `-`, `@`, a tab or a
  carriage return is now prefixed with an apostrophe, so Excel and LibreOffice
  show it as text instead of running it.
- **Other websites can't reach the API**, not even with a plain link or image
  (`Sec-Fetch-Site` must say the request comes from Elucetic's own page).

## 2.13.2 (build 26.12.14.1)

- **Elucetic app switcher** in the top bar (Alt+W, or Alt+1 to Alt+9 to jump straight
  to an app): moves between Elucetic Home, Forensics, Offense and Console. It comes
  from Elucetic.exe (http://127.0.0.1:8760/nav.js) and shows nothing when Elucetic.exe
  isn't running.

## 2.13.1 (build 26.12.13.2)

Part of the Elucetic platform.

- Elucetic Offense is now one app on the Elucetic platform. `Elucetic.exe` starts every
  Elucetic app, and the Elucetic home screen at http://127.0.0.1:8760 lets you pick one.
- The Elucetic logo and a new **All Elucetic apps** button lead back to the home screen.
- `GET /healthz`: a cheap liveness check (`{"ok": true, "version": ...}`) for
  the launcher and the home screen.
- `elucetic-app.json` describes this app to the platform launcher.

## 2.13.0 (build 26.12.13.1)

Compliance mapping, cleaner findings, and a one-command launcher.

- **Compliance mapping.** Every finding is mapped, at read time, to its OWASP
  Top 10 (2021) category, CWE identifier(s) and ISO/IEC 27001:2022 Annex A
  control(s), plus a POPIA view (Condition 7 — Security Safeguards, s19) of
  which issues put personal information at risk. Shown as an OWASP column and a
  per-finding panel in the UI, a dashboard roll-up card, a `/api/compliance`
  endpoint, and a Compliance section in the HTML and DOCX reports.
- **Grouped findings.** The global findings page now collapses repeat sightings
  of the same finding (stable by fingerprint across scans) to its latest
  occurrence with a sighting count, instead of one row per scan. A scan-scoped
  view is unchanged.
- **Unified launcher.** `eluceticctl.py` with `Elucetic.bat` / `elucetic.sh` wrappers:
  one Docker-only entry point (`start`, `stop`, `status`, `logs`, `update`,
  `lab`). `start` builds the stack, waits until healthy and opens the UI.
- **Reproducible lab + CI.** `lab/run.py` stands up vulnerable targets and
  asserts the full scan → prioritise → exploit → evidence → report pipeline;
  GitHub Actions runs the suite on Python 3.10 and 3.12.
- Tests: 14 new (191 total), all passing on SQLite and PostgreSQL.

## 2.12.0 (build 26.12.11.2)

Two features: rank findings by evidence of exploitation, and make the record
of a test provably untampered.

- **Exploitability priority (P1–P4) with plain-English reasons.** Each open
  finding is tiered by rules a client can follow: P1 if Elucetic exploited it with
  Metasploit or the CVE is in CISA's Known Exploited Vulnerabilities (KEV)
  catalog; P2 for critical/high, EPSS ≥ 10%, or a ZAP active-scan verification;
  P3 for medium or EPSS ≥ 1%; P4 otherwise. ZAP's "confirmed" means serious alerts
  at that URL, not exploitation, so it is worded and weighted as verification
  (caught in live testing, where it had over-ranked a missing CSP header).
  Verdicts carry to every later sighting of the same issue, kept per tool so a
  later ZAP run can't mask a Metasploit proof; triaged-out findings drop out. New
  `/api/priorities` (latest finished scan per target, so fixed issues don't
  linger), a priority on every finding, a dashboard **Fix first** card, a
  Priority column and sort, and a **Fix first** section in HTML/DOCX reports.
- **Threat intelligence cache.** CISA KEV and FIRST EPSS are fetched by the
  worker (on start, then every 6 h when older than 24 h) into new
  `threat_intel` / `intel_sources` tables. EPSS is requested 100 CVEs at a time
  and only for CVEs in your findings. A failed or malformed fetch is recorded
  and never wipes the cache, so ranking works offline. Feed URLs are
  configurable for air-gapped mirrors. Settings shows status and a refresh.
- **Tamper-evident audit chain.** Every audit event is sealed (new
  `audit_seals` table) with HMAC-SHA256 over its position, the previous link
  and its contents, keyed by `data/evidence.key` (outside the database).
  Verification pinpoints altered, deleted or missing entries, and flags when
  every entry fails at once as a probable key mismatch rather than mass
  tampering. Sealing is serialised with a Postgres advisory lock; 6 processes
  writing and sealing concurrently produced one contiguous, verified chain.
- **Evidence fingerprints.** When a scan or exploit run finishes, every file
  it produced is SHA-256 hashed into `evidence_files` (ZAP's tool-state home
  excluded), and the manifest digest goes into the sealed log, so changing a
  file, or its recorded hash, is detected. "Verify artifacts" on each scan.
- **Report anchors.** Reports log their own issuance, seal the chain and print
  the chain head (entry + hash), key fingerprint and evidence status; the
  anchor can be checked later under Settings → Evidence integrity.
- **Upgrade path.** Purely additive: four new tables, no existing table
  altered. Existing audit history is sealed on the worker's first start
  (verified against a populated 2.11.3 PostgreSQL database: 3,000 events
  sealed and verified, schema of existing tables unchanged).
- Fixed: two border styles referenced an undefined CSS token, so the
  Settings integrations list and schedule rows rendered without dividers.

Tests: 33 new (177 total), passing on SQLite and PostgreSQL in default and
randomised order; 20 deliberate faults injected into the new code were each
caught.

## 2.11.3 (build 26.12.11.1)

Efficiency review. Every change returns exactly what the code it replaced did
(pinned by new tests that run the old implementation as a reference); measured
on PostgreSQL 16, the production database.

- **Live scan feed: 51 queries per tick down to 2.** `/api/stream` runs every
  second for every open browser tab and serialised 50 scans, each lazily loading
  its engine runs. Runs are now eager-loaded (`selectinload`), as is
  `/api/scans` (101 queries down to 2). Per-tick time 26 ms to 6 ms.
- **Storing results: 2,122 queries down to 8.** `persist_results` did two
  lookups and a flush per finding and one per asset; katana alone reports a
  thousand crawled URLs. Lookups are now batched and written in one flush. A
  40-finding, 1,000-asset result went from 774 ms to 120 ms.
- **Fixed: parallel engines could discard each other's results.** When two
  engines in the same stage stored the same asset at the same moment, one hit
  the assets unique constraint and its whole batch of findings and assets was
  rolled back, with the run marked failed. Rare in practice (it needs near-
  simultaneous finishes) but silent when it happened. The store now retries
  once and merges into the committed row; 25 of 25 forced-contention rounds
  failed before, none after.
- **Console log viewer reads only the tail.** The log endpoint, polled every
  2 s while a scan runs, read and split the whole file; ffuf rewrites its
  progress line many times a second. It now reads back from the end only as
  far as needed: 108 ms to 0.1 ms on a 33 MB log, identical output.
- **Cheaper stop polling.** Each running tool checked for a stop request every
  0.5 s by loading the full scan row (JSON options included). It now reads the
  single flag, once a second. Stop still takes effect within a second.
- **Notifications skip work when nothing is configured.** A finished scan no
  longer loads and summarises all of its findings when no Slack/webhook/
  email/Jira/ADO sink is set.
- **Docker build cache.** The Nuclei-templates layer sat after the
  INSTALL_EXPLOIT_TOOLS build-arg, so toggling the exploit tools re-downloaded
  ~14k templates and reinstalled the Python deps (the old comment claimed the
  opposite). Templates now sit above the arg and pip below it, so editing
  requirements.txt never re-runs the multi-GB Metasploit install. The first
  build after upgrading rebuilds those layers once.
- **Tests: order-independent suite.** Two exploit tests restored state by
  re-activating every "Test Client" engagement, resurrecting stale fixtures and
  making the scan-diff test fail under some orderings (already the case in
  2.11.2). They now restore only their own engagement. 144 tests pass in
  default and randomised order, on SQLite and PostgreSQL.

## 2.11.2 (build 26.12.10.2)

Nuclei throughput tuning, after measuring a full scan sitting ~130s on Nuclei
while every other engine finished in seconds.

- **Nuclei now runs with real concurrency and bounded requests.** The engine
  gained `-c` (template concurrency, default 50) so the rate limit is the true
  ceiling rather than the default 25 templates in flight, and `-timeout 5
  -retries 1` so a few unresponsive templates no longer stretch the tail of
  every scan at ~99%. The default request rate moved from 100 to Nuclei's own
  default of 150. Measured on the lab: a full 9-engine scan dropped from ~204s
  to ~150s, with Nuclei itself from ~180s+ to ~130s.
- **Scan speed and template concurrency are now operator controls.** The New
  Scan form has a Nuclei "Scan speed" preset (Polite 100 / Balanced 150 / Fast
  300 / Aggressive 500 req/s, or Custom) that drives the request-rate and
  concurrency fields, both also editable directly. The existing severity picker
  now carries a note that unchecking `info` drops thousands of low-value
  templates and cuts scan time sharply — so the speed/coverage trade-off is the
  operator's to make per engagement rather than a baked-in default.

## 2.11.1 (build 26.12.10.1)

Two fixes that make the exploit tab's verdicts reliable, found by driving the
full scan -> suggest -> exploit chain against live targets in the Docker stack:
a self-built OpenSSL 1.0.1f Heartbleed server and DVWA.

- **Each ZAP run now binds its own proxy port.** The per-run `-dir` home added
  in 2.11.0 isolated ZAP's session files but not its proxy, so concurrent ZAP
  runs still collided on the default port 8080 and one would fail to start
  ("ZAP produced no report"). Each run now gets a free port via `-port`. Three
  concurrent ZAP scans against DVWA now all return a confirmed verdict with
  evidence (previously one or two of three failed).
- **Metasploit verdicts now recognise a positive result, not just the word
  "vulnerable".** The openssl_heartbleed module reports success as a memory
  leak (`[+] Heartbeat response with leak`), so the parser read a genuine
  exploitation as "inconclusive". It now treats an opened session, a reported
  leak, a successful login, or any Metasploit `[+]` success marker as confirmed,
  while a bare module *search* stays inconclusive. Evidence now shows
  Metasploit's own status lines instead of the raw binary leak dump. Verified
  end-to-end: a live module run against the Heartbleed target leaks 64 KB and
  Elucetic records a **confirmed** verdict.

## 2.11.0 (build 26.12.09.2)

Three fixes found by running the full tool-chain + exploitation against live
vulnerable targets (DVWA, by container IP) in the Docker stack.

- **Nuclei templates are now bundled in the image.** Nuclei ships with no
  templates, so every Nuclei stage was failing ("no templates provided"). The
  Dockerfile now runs `nuclei -update-templates` at build time (the earlier
  `-duc` form was a silent no-op). With templates present Nuclei correctly
  found DVWA's exposed setup page (high), a config-files listing (medium), and
  the full set of missing-header / cookie issues.
- **Exploit suggestions now recognise web findings by URL/engine, not just
  category.** Nuclei tags its findings by template type, so the old
  `category in ("web","content")` gate meant Nuclei's web vulns never produced
  a ZAP suggestion. A finding now counts as web if it carries an http(s)
  location or came from a web-facing engine (nuclei/httpx/katana/ffuf/
  gowitness). After this, a ZAP active scan launched against DVWA and returned
  a **confirmed** verdict with real evidence (Apache known-vuln, missing CSP,
  clickjacking).
- **ZAP runs are isolated per run.** Each launch now gets its own ZAP home
  (`-dir <run>/zaphome`) instead of sharing `~/.ZAP`, so concurrent exploit
  runs no longer clobber each other's session/report.

Also verified in the same pass: Metasploit 6.5.15 and ZAP 2.17.1 install and
run in the exploit-tools image; nmap/httpx/katana/gowitness/ffuf produce
accurate results; subfinder/dnsx/sslyze correctly skip when given an IP or a
non-HTTPS target.

## 2.10.0 (build 26.12.09.1)

Optional Metasploit + OWASP ZAP in the image, so operator-launched exploit and
verification actions actually run instead of reporting the tool is missing.

- New Dockerfile build arg `INSTALL_EXPLOIT_TOOLS` (default `false`). When
  `true`, the runtime image also installs the Metasploit Framework (Rapid7
  omnibus — bundles its own Ruby) and OWASP ZAP 2.17.1 (with a headless JRE),
  symlinking `msfconsole` and `zap.sh` onto PATH. The existing
  `ExploitExecutor` discovery finds them with no code change.
- docker-compose passes it through for all three services (they share the
  `elucetic:local` image): set `ELUCETIC_INSTALL_EXPLOIT_TOOLS=true` and
  `docker compose build`. Documented in `.env.example`.
- Off by default on purpose: enabling it adds ~2 GB to the image and a wider
  Ruby/JRE footprint. The slim default image is unchanged, and a launch there
  still fails cleanly with an install hint.
- No application-code or test changes; the execution path, scope gating and
  verdict parsing are unchanged from 2.6.0.

## 2.9.0 (build 26.12.08.5)

Front-end wiring for the tier-2 features — they were API-complete; now they're
usable from the Proton UI. No backend behaviour changed.

- **Schedules** page: list / create / pause / delete recurring scans, with a
  live scope pre-flight when creating one (same authorisation check as a manual
  scan).
- **Queue** page: running and queued scans (with position), active exploit
  runs, and capacity / per-client load — refreshes live over the scan stream.
- **Authenticated testing**: an "Authenticated testing" section in the New Scan
  modal (session cookie, bearer/JWT, custom headers), posted under
  `options.auth`.
- **Exploit**: the worklist is now launchable — each suggestion has a Launch
  button (intrusive ones confirm first), and a "Recent actions" panel shows
  each run's status, verdict and evidence, with a stop control.
- **Settings** page: integration status (configured / not set), notification
  threshold, report branding and scale limits, plus a "Send test notification"
  button. New `GET /api/settings` backs it (no secrets echoed).
- CSS: added sizing for icons placed directly in cards and card titles — fixes
  the new banners and a pre-existing oversized icon on the Tools page.
- Verified headless (Chromium): all new pages render with zero console errors.
- Tests: +2 API (settings overview exposes no secrets; integrations status and
  the test endpoint's refusal when nothing is configured). 136 total.

## 2.8.0 (build 26.12.08.4)

Scale — safe horizontal workers, per-client fairness, and a queue view.

- **Horizontal workers.** Each scan now records the worker running it and a
  heartbeat (bumped on every progress write, so even a long engine keeps the
  scan alive). A new heartbeat reaper (`reap_stale_scans`, beat task
  `elucetic.reap_tick`, every 60s) reclaims only scans whose worker has gone
  silent past `ELUCETIC_SCAN_STALE_SECONDS` (default 300). Worker startup now
  delegates to the reaper instead of blanket-interrupting every running scan —
  so `docker compose up -d --scale worker=N`, and restarting any worker, never
  clobbers scans that are live on other workers. Leftover tool processes are
  killed only on the host that owned the scan.
- **Per-client rate limit.** `ELUCETIC_MAX_ACTIVE_SCANS_PER_CLIENT` (0 = off) caps
  active (queued + running) scans per engagement, enforced in both the manual
  submit path and the scheduler, so one client can't monopolise the queue. A
  scheduled run that would exceed the cap is deferred to the next tick, not
  dropped.
- **Queue view.** New `GET /api/queue` returns running and queued scans
  (queued with position), active exploit runs, and capacity/per-client load —
  the backend for a queue UI.
- Tests: +4 (reaper spares live scans / reclaims stale and never-heartbeat
  scans, per-client cap returns 429, queue endpoint lists running + queued with
  positions); existing orphan-recovery test updated for heartbeat semantics.
  134 total.

## 2.7.0 (build 26.12.08.3)

Integrations — a finished scan can now reach the places a team actually works:
Slack, a generic webhook (Teams/custom), email, and ticket trackers (Jira,
Azure DevOps).

- New `elucetic/notify.py`. When a scan reaches a terminal state, `finalize_scan`
  dispatches a summary (counts by severity, target, status) to every
  configured sink; Jira and ADO open one Bug per finding at or above
  `ELUCETIC_NOTIFY_MIN_SEVERITY`. `ELUCETIC_NOTIFY_ON_STATUS` controls which end
  states notify (default completed + partial).
- All network I/O goes through two small functions (`_http_post`,
  `_smtp_send`), so delivery is fully testable without real traffic. Delivery
  is best-effort: a failing sink is written to the audit trail and never
  touches the scan's own status.
- Secrets (SMTP password, Jira/ADO tokens) are configured via `ELUCETIC_*`
  settings only — never stored in the database and never returned by the API.
- New endpoints: `GET /api/integrations` (which sinks are configured, no
  secrets) and `POST /api/integrations/test` (fire a harmless test message).
- `.env.example` documents every integration setting.
- Tests: +7 (configured-flags, severity gate, payload shape, dispatch to all
  sinks with network stubbed, status gate, below-threshold opens no tickets,
  failing webhook reported not raised). 130 total.

## 2.6.0 (build 26.12.08.2)

Operator-driven exploit execution — Elucetic can now *launch* the ZAP and
Metasploit actions it used to only suggest, while keeping the human firmly in
the loop. Nothing changed about the core rule: Elucetic never auto-exploits.

- New `elucetic/exploit_exec.py` (executors) and `elucetic/exploit_runner.py`
  (runner). A launch locates the real tool (`msfconsole`, `zap.sh`), builds a
  scoped command, runs it under the shared cancellable/time-limited process
  runner, and reads a plain verdict (`confirmed` / `not_confirmed` /
  `inconclusive`).
- Safety model, enforced in code:
  - The target is taken from the **finding**, never from the request — the
    operator chooses *which* suggestion to run, not *what* to run it against,
    so an action can't be steered outside the finding's own host/URL.
  - Only a suggestion Elucetic itself generated for that finding can be launched
    (`suggestion_index` into `suggest_for_finding`); arbitrary module strings
    are impossible.
  - Scope is re-checked at launch **and** again in the runner at fire time,
    exactly like a scan. An engagement that expires in between stops the run.
  - Metasploit module runs are bounded to the single RHOST; a CVE "search" is
    just a search. Intrusive actions need an explicit acknowledgement.
  - Every step is audited (queued / launched / finished, or denied/blocked).
- New `ExploitRun` model and endpoints: `POST /api/exploit/launch`,
  `GET /api/exploit/runs`, `GET /api/exploit/runs/{id}`,
  `POST /api/exploit/runs/{id}/stop`. `GET /api/exploit/plan` now reports
  `executable: true` but spells out that launching is by hand only.
- Tests: +6 (launch runs the tool and records a verdict, target comes from the
  finding, scope-gate denial at launch, bad-suggestion rejection, intrusive
  acknowledgement). 123 total.

## 2.5.0 (build 26.12.08.1)

Authenticated web-app testing — so a scan can reach the logged-in surface of
an app, not just its public pages.

- New `elucetic/webauth.py`: a tool-agnostic HTTP-auth model. A session cookie, a
  bearer/JWT token and custom API-key headers all normalise to one validated
  list of request headers (`normalize_auth`). Header names are checked against
  the RFC token grammar and every value is scanned for CR/LF and other control
  characters, so a crafted credential can't inject a second header or break out
  of the tool's argument list.
- The headers are sent by every web-facing engine — httpx, katana, Nuclei and
  ffuf via `-H`, gowitness via `--header` — through a shared
  `EngineContext.header_args()`. Recon/TLS/port engines ignore them. Tools on
  PATH need no change; the credentials are supplied per scan under
  `options.auth` (`bearer`, `cookie`, `headers`).
- Secrets never leak into what Elucetic persists or shows: the recorded command
  in the audit log and UI is run through `redact_command` (values become
  `<redacted>`), and the API echoes only the header *names*
  (`redacted_options`) — never the token or cookie — for both scans and
  schedules.
- Auth is validated at submission, so a malformed credential is rejected
  before a scan starts, not mid-run.
- Tests: +18 (normalisation, CRLF rejection, per-engine injection, redaction,
  end-to-end "headers reach the tool but the secret is redacted everywhere").
  118 total.

## 2.4.0 (build 26.12.06.3)

Scheduled scans — the scheduling half of the diffing feature, so a client can
be re-assessed automatically on a fixed cadence and each run diffs against the
last.

- New `elucetic/scheduler.py`: `run_due_schedules()` finds active, due schedules,
  respects the `MAX_ACTIVE_SCANS` capacity cap, and advances each schedule's
  clock *before* the authorisation check so a denied run can't re-fire in a
  tight loop. Every fire re-runs the exact same scope + in-date-engagement
  gate as a manual scan — an expired or missing engagement is denied and
  audit-logged, never scanned.
- `create_scan` refactored into reusable `_spawn_scan()` / `_queue_run()` so
  the scheduler and the manual path share one authorisation gate (no second
  code path that could drift out of sync with the safety checks).
- New `Schedule` model + CRUD: `GET/POST /api/schedules`,
  `PATCH/DELETE /api/schedules/{id}`. Creating a schedule requires the target
  to be authorised *now* (same validation as a scan); `interval_hours`
  defaults to weekly, `start_now` optional.
- Celery beat ticks `elucetic.schedule_tick` every 60s; a `beat` service added to
  docker-compose (single replica).
- Tests: +4 (schedule CRUD, due-fire, expired-engagement denial, unauthorised
  rejection), isolation-hardened with per-test targets. 98 total.

## 2.3.0 (build 26.12.06.2)

Scan-to-scan diffing and a re-test report — so a repeat engagement shows a
client what actually changed. (The scheduling half of this feature follows
in the next build.)

- New `elucetic/diffing.py`: pure `diff_findings()` matches findings across two
  scans by fingerprint and returns new / fixed / still-open sets with
  per-severity counts. Dismissed findings don't count as fixed or still-open.
- `GET /api/scans/{id}/diff` compares a scan against the most recent earlier
  scan of the same target (preferring the same engagement); the first scan of
  a target reports everything as new.
- `GET /api/scans/{id}/report?format=retest` renders a branded re-test /
  verification report (new, still-open, fixed) — the white-label report's
  retest companion.
- `finding_out` now exposes `fingerprint` and `finding_key` (additive).
- Tests: +6 (diff classification, dismissed handling, no-baseline, severity
  sort, diff endpoint, retest report). 94 total.

## 2.2.0 (build 26.12.06.1)

White-label reporting, so a consultancy can put its own identity on client
reports instead of Elucetic's.

- Report company name, logo, accent colour and a contact line are now
  configurable (`ELUCETIC_REPORT_COMPANY`, `ELUCETIC_REPORT_LOGO`,
  `ELUCETIC_REPORT_ACCENT`, `ELUCETIC_REPORT_CONTACT`) and flow into both the HTML
  and Word reports. The logo is embedded in the HTML and inserted into the
  Word document; a missing or unreadable logo falls back to the default mark
  and never breaks the report.
- Defaults keep Elucetic's own branding, so existing behaviour is unchanged.
- A small 'generated with Elucetic' credit remains in the footer.
- Tests: +5 (default branding, applied branding, blank-value fallback, logo
  embedding + bad-path fallback, Word company name). 88 total.

## 2.1.0 (build 26.12.06)

Containerised the whole stack. This is an architecture change, not a
behaviour change: the scanners, the API and the worker now run in Docker,
so a machine only needs Docker Desktop — no Python, Nmap, Npcap or
install_tools step, and no Windows Firewall prompts (scan traffic leaves
the container, not a blocked Windows app).

- New `Dockerfile`: a slim Debian image with the nine scanner tools baked in
  (pinned, checksum-verified via `tools/fetch_tools.sh`), nmap, chromium for
  gowitness, and the app in a venv. Not Kali — just the tools Elucetic uses, so
  it stays small and the bundled-tool licensing is contained.
- `docker-compose.yml` now runs postgres, redis, the api and the worker from
  one `docker compose up -d --build`. The API is published to 127.0.0.1 only,
  so the localhost-only guarantee is preserved at the Docker layer; the
  database and queue are no longer exposed to the host at all.
- The worker gets NET_RAW/NET_ADMIN so nmap can run SYN scans in-container.
- Scanning logic is unchanged: engines find the tools on PATH via the
  existing `which` fallback, so no engine code was touched.
- `start_windows.bat` / `stop_windows.bat` now drive compose; added
  `start.sh` for macOS/Linux. The DB password is parameterised
  (`ELUCETIC_DB_PASSWORD`, defaults to `elucetic`).

## 2.0.5 (build 26.12.06)

First-run usability for a clean machine. No changes to the application code.

- `start_windows.bat` now runs `install_tools.ps1` automatically on first
  launch when the scanner tools are missing, so a single double-click fetches
  the scanners and Nuclei templates, builds the Python environment and starts
  the app. Docker Desktop, Python 3.12 and Nmap remain prerequisites — those
  can't be installed unattended.

## 2.0.4 (build 26.12.03)

Code-review pass over the non-pentesting layer (web/API, reporting,
launcher), plus one requested fix to target normalisation. No changes to
the scanning engines or exploit logic.

- **Findings list kept the most *recent* findings when capped, not the most
  *severe*.** `GET /api/findings` ordered by recency before applying the row
  limit, then re-sorted by severity in Python — so on a busy store the limit
  could drop criticals in favour of newer info-level rows. Severity is now
  ranked in SQL before the limit, so a capped page keeps the worst findings.
- **Download filenames are now sanitised.** `Content-Disposition` names for
  CSV/JSON exports and HTML/Word reports were built straight from the scan
  target (which contains `:` and `/`, and must never reach a header raw).
  They are now reduced to a filename-safe slug.
- **Word report: finding meta-line is actually italicised now.** The style
  was being set on the paragraph, which has no such property — a silent
  no-op; it now applies to the run.
- **Scope: bracketed IPv6 targets with a port are normalised correctly.**
  `[::1]:8765` previously reduced to the malformed `::1]:8765` and was
  rejected; it now resolves to `::1` and is scope-gated like any other
  address. URL-form IPv6 (`http://[::1]:8765/`) already worked. This only
  *correctly admits* a well-formed target — it does not widen scope.
- Launcher usage text lists the `takeover` command.
- Tests: +4 (filename safety, severity-before-limit, IPv6 normalisation and
  its scope gating). 83 total.

## 2.0.3 (build 26.12.01.1)

Follow-up to 2.0.2's Nuclei change, after the 150-target cap still produced
2.8M requests against the production test site.

- **Nuclei now scans the live host root(s) by default, not the crawl.**
  Nuclei's full template suite is ~18,000 requests *per target*, so even 150
  crawled paths came to ~2.8M requests (hours of traffic) — still far too
  much for a production system. The default scan now runs the full suite
  against the host root(s) only (~37K requests, a few minutes) for complete
  host/CVE/misconfiguration/header/TLS/SSH coverage. Per-path testing of the
  crawl is now a deliberate opt-in (`scan_crawled`), still capped at
  `max_targets` distinct paths. Katana's full crawl is still recorded as
  assets either way, for ffuf and manual/authenticated follow-up.
- Tests: host-root default, and the scan_crawled opt-in cap.

## 2.0.2 (build 26.12.01)

Found while running an authorised external scan against a live production
site (rakazo.jcbscomputer.co.za).

- **Fixed: sslyze runs were marked "failed" on perfectly healthy servers.**
  sslyze exits with code 1 when a server isn't compliant with its default
  "intermediate" TLS policy — even when the TLS is clean and the scan
  completed and wrote a full report. Elucetic treated any non-zero exit with no
  findings as a failure and discarded the result. Engines can now confirm
  from their own output artifact that a run completed (`produced_valid_output`),
  so a benign non-zero exit no longer shows the operator a false failure. A
  clean server now correctly reads "completed, 0 findings".
- **Fixed: Nuclei could fan out to millions of requests on a real site.**
  Against a target whose crawl returned ~1,100 URLs, Nuclei was about to fire
  every template at every URL (~3.7M requests, ~10 hours) — far too much
  traffic for a production system. Nuclei now tests distinct **paths** only
  (query-string variants collapse to one) and is capped at 150 targets by
  default (`max_targets`, operator-adjustable). The full crawl is still
  recorded as assets. This cut the same scan to ~37K requests (~6 minutes).
- Tests: +4 (sslyze exit-code recovery end-to-end, path-collapse, target cap).

## 2.0.1 (build 26.11.30.4)

Verified live against badssl.com's test hosts (expired, self-signed,
tls-v1-0, tls-v1-1) and the local WordPress lab.

- **Fixed a false positive: every HTTPS server was reported as "Vulnerable to
  the ROBOT attack" (high).** sslyze's all-clear verdict
  `NOT_VULNERABLE_NO_ORACLE` contains the word "VULNERABLE", and the check
  used a substring test. Now only `VULNERABLE_STRONG_ORACLE` (high) and
  `VULNERABLE_WEAK_ORACLE` (medium) are findings. Re-run TLS scans from 2.0.0
  and mark any ROBOT findings from them as false positives.
- Certificate findings now say what is wrong: **expired** (with the date),
  **not yet valid**, **self-signed**, or **incomplete chain**, worked out from
  the certificate itself instead of a generic "did not validate".
- New low-severity finding when a trusted certificate expires within 30 days.
- Protocol names read properly ("TLS 1.0", not "TLS 1 0").
- 10 new regression tests built from real sslyze 7 output (72 total).

## 2.0.0 (build 26.11.30) - Generation 2

A platform, not just a scanner. The UI is now organised into Recon & Scan,
Exploit and Report, and four new recon/scan tools join the pipeline.

### New tools (nine total, three stages)
- **dnsx** resolves subfinder's subdomains, so dead DNS records are separated
  from live hosts on the Assets page.
- **katana** crawls the live site (links + JavaScript). Nuclei and ffuf now
  test every crawled URL, not just the home page - where parameterised checks
  find things.
- **sslyze** checks TLS protocols, cipher strength and certificate validity
  (installed as a Python dependency).
- **gowitness** screenshots each live web service; the shots go into reports.
- The scan now runs in three stages: discovery (subfinder/Nmap/httpx) →
  enrichment (dnsx/katana/sslyze/gowitness) → testing (Nuclei/ffuf).

### Report section
- Generate a client-ready report from any completed scan: a self-contained
  HTML page (print to PDF) and an editable Word (.docx) document, with an
  executive summary, findings worst-first with evidence, and appendices for
  assets and screenshots.

### Exploit section (operator-driven)
- Elucetic maps confirmed, in-scope findings to the tool and module that fits
  (e.g. Heartbleed → a Metasploit module, an admin panel → a ZAP active scan),
  ranked worst-first, with a risk label on each. Every suggestion stays inside
  the engagement scope. Nothing is exploited automatically. Launching (ZAP +
  Metasploit) lands in the next drop; this build ships the worklist and the
  design.

### Also
- An engine can now be cleanly "skipped" when its input isn't there (dnsx with
  no subdomains, sslyze with no HTTPS service) instead of failing.
- New scan presets: Quick recon, Network, Web, TLS, Full.

## 26.11.30.3

Fixes from the first full scan of the local WordPress lab.

- **`localhost` targets now work.** subfinder, httpx and Nuclei resolve names with their own DNS client, which on Windows can't resolve `localhost` ("no address found for host"). httpx therefore found nothing and Nuclei and ffuf were skipped. Elucetic now hands every tool `127.0.0.1` when the target is `localhost`.
- **Nuclei no longer abandons a confirmed-live target.** When httpx has confirmed the service is up, Nuclei runs with `-nmhe`, so a few errors (here, a WordPress redirect to `localhost`) can't make it drop the host part-way. The lab scan had ended at 28% of its templates.
- **ffuf redirects are no longer treated as discoveries.** A 3xx response on a sensitive-looking path (`/.git/HEAD`, `/actuator/env`, ...) is now info, not low. WordPress and many other apps redirect any unknown path, so a redirect doesn't prove the file exists.

## 26.11.30.2

- **Stopping Elucetic now works under Windows Terminal.** `stop_windows.bat` used to find Elucetic's windows by title. When Windows Terminal hosts the console, those titles belong to the terminal, so the stop matched nothing and Elucetic kept running. Stopping is now done by `python -m elucetic stop`, which finds Elucetic's web app and worker by their own command lines, from any release, and kills them together with any running scan tools.
- **Starting a release replaces the one already running.** `start_windows.bat` now runs `python -m elucetic takeover` before launching, stopping any Elucetic from this or another release folder. Previously, starting a new release while an old one ran left two scan workers sharing one queue, so the old code could pick up new scans.
- **New `python -m elucetic status` command.** It lists the Elucetic processes that are running and which folder each one is running from.

## 26.11.30.1

Fixes found during the first live scan, against `vulnweb.com` and `testphp.vulnweb.com`, neither of which responded from this network.

- **Nmap now says when nothing answered.** Nmap no longer runs with `--open`, which dropped the host from its output entirely when no port was open. Elucetic now records an explicit finding: "No ports responded: host unreachable or fully firewalled", or "No open ports found" when ports are closed rather than silently filtered. An empty result can no longer pass for a clean host.
- **Nuclei and ffuf skip dead targets.** When httpx runs and finds no live web service, Nuclei and ffuf are marked skipped with the reason, instead of spending minutes collecting timeouts (ffuf had logged 287 errors from 287 requests).
- **Both schemes tried without httpx.** When httpx isn't selected, Nuclei and ffuf now try both `https://` and `http://` rather than assuming HTTPS.
- **Skipped tools show neutrally.** A skipped tool's reason is now shown in normal text instead of red error styling.
- Window titles are now `Elucetic [version]`. The title-based stop this was meant to fix turned out not to work under Windows Terminal; see 26.11.30.2.

## 26.11.30 — first release of the rebuild

Ground-up rewrite of Elucetic. Nothing is carried over from Elucetic-Universal except the safety model, which was ported and strengthened.

### Engines
- Replaced OWASP Nettacker with five specialist tools: subfinder, Nmap, httpx, Nuclei and ffuf.
- Two-stage pipeline. Nuclei and ffuf target the live URLs httpx discovers.
- Per-tool progress is parsed from each tool's own output: Nmap timing lines, Nuclei JSON stats, ffuf request counters, and live counts for subfinder and httpx.
- Tool binaries are identified by their version output, so an unrelated program with the same name (for example Python's `httpx` command) is never run by mistake.
- ffuf auto-calibrates per host, replacing the old soft-404 baseline workaround.

### Platform
- FastAPI replaces Flask. PostgreSQL replaces SQLite. Celery and Redis replace in-process threads.
- Live UI updates over server-sent events.
- One shared process supervisor for every tool, with streaming output, a hard time limit, process-tree kill on stop, and partial results kept.
- Worker start-up recovers scans orphaned by a crash and kills their leftover tool processes.
- The launcher refuses to start when the port is already in use, instead of letting an old instance keep serving.
- The version is shown in the UI, the window titles and the health endpoint.

### Interface
- New UI with dark and light themes: sidebar navigation, a slide-in detail drawer, animated progress, and toasts.
- Pages: Dashboard, Scans, Findings (filters and bulk triage), Assets (scope-aware, one-click scan), Engagements, Audit log, Tools.
