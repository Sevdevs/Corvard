# Elucetic lab — reproducible demo & regression test

One command stands up a self-contained lab, points Elucetic at it, verifies the
exploits for real, and asserts the outcome. It doubles as the project's
end-to-end regression test: if a change breaks the scan → prioritise → exploit →
evidence → report pipeline, the lab fails.

```bash
python lab/run.py                 # full stack + all 9 engines
python lab/run.py --profile fast  # quick subset (nmap/httpx/sslyze), a few minutes
python lab/run.py --skip-stack    # reuse an already-running Elucetic stack
python lab/run.py --down          # tear the lab targets down
```

On Windows you can also run `lab\run.bat --profile fast`.

## Requirements

Only **Docker** on the host — no Python packages, no Nmap, nothing else. The
scanner and exploit tools live inside the Elucetic image, which the lab builds with
the exploit tools (Metasploit + OWASP ZAP) baked in.

## What it builds

Two disposable, deliberately-vulnerable targets on their own `eluceticlab` network
(see `docker-compose.lab.yml`):

| Target | What it is | What Elucetic should find |
| --- | --- | --- |
| `heartbleed` | OpenSSL 1.0.1f TLS server (`lab/heartbleed/`) | CVE-2014-0160, **confirmed live by Metasploit** |
| `dvwa` | Damn Vulnerable Web Application | web issues, **verified by an OWASP ZAP active scan** |

The Elucetic worker is connected to that network for the run, so scans and exploit
checks can reach the targets and nothing else. Everything is throwaway and bound
to localhost — **never expose these targets to a real network.**

## What it asserts (`lab/_incontainer/check.py`)

- the API reports the build's own version;
- CISA KEV and FIRST EPSS threat intel are loaded;
- the audit chain is sealed and intact;
- the Heartbleed finding is ranked **P1**, with *exploit confirmed by Elucetic*,
  *CISA KEV* and *EPSS* among its reasons;
- scan and exploit evidence is recorded and tamper-evident;
- the generated report carries the Fix-first section, the evidence-integrity
  section, and a chain anchor that verifies.

It exits non-zero if any check fails, so `run.py` (and CI, wired to a live
stack) can gate on the result.

## The two scripts that run inside the stack

`run.py` copies these into the `api` container and executes them there, so they
talk to the API over localhost exactly as an operator would:

- `_incontainer/driver.py` — creates the engagement, runs the scan, launches the
  Metasploit/ZAP verification actions, prints the verdicts.
- `_incontainer/check.py` — the assertions above.

## Teardown

```bash
python lab/run.py --down
```

tears down the lab targets and disconnects the worker. The Elucetic stack itself is
left running; stop it with `docker compose down` (add `-v` to drop its volumes).
