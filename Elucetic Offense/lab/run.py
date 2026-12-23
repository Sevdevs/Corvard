#!/usr/bin/env python3
"""One command to stand up an Elucetic lab, scan it, verify exploits, and assert
the results — a reproducible demo and a regression test in one.

    python lab/run.py                 # full stack + all engines
    python lab/run.py --profile fast  # quick subset (a few minutes)
    python lab/run.py --skip-stack    # reuse an already-running Elucetic stack
    python lab/run.py --down          # tear the lab targets down

What it does:
  1. builds + starts the Elucetic stack with the exploit tools baked in,
  2. builds + starts two disposable, deliberately-vulnerable targets
     (a Heartbleed TLS server and DVWA) on their own network,
  3. connects the Elucetic worker to that network,
  4. runs a scan + the Metasploit/ZAP verification actions against them,
  5. asserts the outcome (Heartbleed ranked P1 and confirmed, intel loaded,
     audit chain sealed, evidence tamper-evident, report anchor verifies).

Everything it creates is throwaway and bound to localhost. Only Docker is
required on the host — no Python packages, no Nmap, nothing else.
"""
import argparse
import os
import pathlib
import subprocess
import sys
import tempfile
import time

REPO = pathlib.Path(__file__).resolve().parent.parent
LAB_COMPOSE = "docker-compose.lab.yml"
LAB_NET = "eluceticlab"
INCON = REPO / "lab" / "_incontainer"


def run(cmd, *, env=None, check=True, capture=False, quiet=False):
    """Run a command from the repo root, streaming or capturing its output."""
    if not quiet:
        print("  $ " + " ".join(cmd))
    full_env = dict(os.environ, **(env or {}))
    if capture:
        p = subprocess.run(cmd, cwd=REPO, env=full_env, text=True,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    else:
        p = subprocess.run(cmd, cwd=REPO, env=full_env)
    if check and p.returncode != 0:
        out = (p.stdout or "") if capture else ""
        raise SystemExit(f"command failed ({p.returncode}): {' '.join(cmd)}\n{out}")
    return p


def dc(*args):
    """docker compose for the main Elucetic stack."""
    return ["docker", "compose", *args]


def dc_lab(*args):
    """docker compose for the lab targets."""
    return ["docker", "compose", "-f", LAB_COMPOSE, *args]


def compose_id(service, *, lab=False):
    cmd = (dc_lab if lab else dc)("ps", "-q", service)
    out = run(cmd, capture=True, quiet=True, check=False).stdout.strip()
    return out.splitlines()[0].strip() if out else ""


def container_ip(cid):
    out = run(["docker", "inspect", "-f",
               "{{.NetworkSettings.Networks." + LAB_NET + ".IPAddress}}", cid],
              capture=True, quiet=True, check=False).stdout.strip()
    return out


def require_docker():
    try:
        p = subprocess.run(["docker", "info"], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
    except FileNotFoundError:
        raise SystemExit("Docker is not installed or not on PATH. Install Docker and retry.")
    if p.returncode != 0:
        raise SystemExit("Docker is installed but not running. Start Docker (Desktop) and retry.")


def teardown():
    print("[*] Tearing down lab targets")
    worker = compose_id("worker")
    if worker:
        run(["docker", "network", "disconnect", "-f", LAB_NET, worker], check=False, quiet=True)
    run(dc_lab("down", "-v"), check=False)
    # Legacy containers from the older .bat-based lab, if any are still around.
    run(["docker", "rm", "-f", "hbtarget", "dvwa"], check=False, quiet=True)
    print("[*] Done. The Elucetic stack itself is left running (stop it with: docker compose down).")


def main():
    ap = argparse.ArgumentParser(description="Stand up and verify an Elucetic lab.")
    ap.add_argument("--profile", choices=["full", "fast"], default="full",
                    help="engine set for the scan (default: full)")
    ap.add_argument("--skip-stack", action="store_true",
                    help="assume the Elucetic stack is already running; don't build/start it")
    ap.add_argument("--no-build", action="store_true",
                    help="start containers without rebuilding images")
    ap.add_argument("--down", action="store_true",
                    help="tear the lab targets down and exit")
    args = ap.parse_args()

    require_docker()

    if args.down:
        teardown()
        return

    build = [] if args.no_build else ["--build"]

    if not args.skip_stack:
        print("[1/6] Building + starting the Elucetic stack (exploit tools baked in)")
        # The exploit tools are a build-time arg; set it before build.
        run(dc("up", "-d", *build), env={"ELUCETIC_INSTALL_EXPLOIT_TOOLS": "true"})
    else:
        print("[1/6] Reusing the running Elucetic stack (--skip-stack)")

    api = compose_id("api")
    worker = compose_id("worker")
    if not api or not worker:
        raise SystemExit("Elucetic api/worker containers not found. Start the stack first "
                         "(docker compose up -d) or drop --skip-stack.")

    print("[2/6] Building + starting the lab targets")
    run(dc_lab("up", "-d", *build))
    run(["docker", "rm", "-f", "hbtarget", "dvwa"], check=False, quiet=True)  # clear legacy names

    print("[3/6] Connecting the Elucetic worker to the lab network")
    run(["docker", "network", "connect", LAB_NET, worker], check=False, quiet=True)

    hb_id = compose_id("heartbleed", lab=True)
    dv_id = compose_id("dvwa", lab=True)
    hb_ip = container_ip(hb_id)
    dv_ip = container_ip(dv_id)
    if not hb_ip or not dv_ip:
        raise SystemExit(f"could not resolve lab target IPs (heartbleed={hb_ip!r} dvwa={dv_ip!r})")
    print(f"      heartbleed={hb_ip}  dvwa={dv_ip}")

    print("[4/6] Waiting for DVWA to come up")
    deadline = time.time() + 240
    code = "000"
    while time.time() < deadline:
        code = run(["docker", "exec", worker, "sh", "-lc",
                    f"curl -s -o /dev/null -w '%{{http_code}}' http://{dv_ip}/login.php"],
                   capture=True, quiet=True, check=False).stdout.strip().strip("'")
        if code == "200":
            break
        time.sleep(5)
    print(f"      DVWA http={code}" + ("" if code == "200" else "  (continuing anyway)"))

    # Hand the targets and scripts to the api container.
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as tf:
        tf.write(f"heartbleed={hb_ip}\ndvwa={dv_ip}\n")
        targets_file = tf.name
    run(dc("cp", targets_file, "api:/tmp/targets.txt"), quiet=True)
    os.unlink(targets_file)
    run(dc("cp", str(INCON / "driver.py"), "api:/tmp/driver.py"), quiet=True)
    run(dc("cp", str(INCON / "check.py"), "api:/tmp/check.py"), quiet=True)

    print(f"[5/6] Running the lab scan + exploit verification (profile: {args.profile})")
    run(dc("exec", "-T", "api", "python", "-u", "/tmp/driver.py", "--profile", args.profile))

    print("[6/6] Checking the results")
    result = run(dc("exec", "-T", "api", "python", "-u", "/tmp/check.py"), check=False)

    print()
    if result.returncode == 0:
        print("LAB RESULT: PASS")
        print("Open the UI at http://127.0.0.1:8765 to explore the findings and report.")
        print("Tear the targets down with:  python lab/run.py --down")
    else:
        print("LAB RESULT: FAIL  (see the checks above)")
    sys.exit(result.returncode)


if __name__ == "__main__":
    main()
