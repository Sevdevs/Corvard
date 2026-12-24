# syntax=docker/dockerfile:1
#
# Elucetic all-in-one image: the scanner tools, the API and the Celery worker.
# Built once; the same image runs as both the `api` and `worker` services in
# docker-compose.yml. This is what removes the per-machine tool install and the
# Windows firewall/Npcap friction — a host only needs Docker.

# ---- stage 1: fetch the scanner tool binaries (Linux x64) ------------------
FROM debian:bookworm-slim AS tools
RUN apt-get update && apt-get install -y --no-install-recommends \
        curl ca-certificates unzip tar \
    && rm -rf /var/lib/apt/lists/*
COPY tools/fetch_tools.sh /tmp/fetch_tools.sh
RUN chmod +x /tmp/fetch_tools.sh && /tmp/fetch_tools.sh /out

# ---- stage 2: runtime ------------------------------------------------------
# Kali rolling is the base so the platform's engines can pick up Kali's tools
# (whatweb, nikto, wafw00f today, more as engines are added). The pinned Go
# scanners from stage 1 are still copied in, so the existing engines keep the
# exact versions Elucetic was tested against rather than whatever Kali ships.
FROM kalilinux/kali-rolling AS runtime
ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PATH="/opt/venv/bin:$PATH" \
    ELUCETIC_TOOLS_DIR=/usr/local/bin

# nmap for port scanning; chromium so gowitness can take screenshots;
# python for the app itself.
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap chromium ca-certificates \
        python3 python3-venv \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sf /usr/bin/chromium /usr/bin/google-chrome

# Scanner binaries from stage 1, onto PATH (the engines find them via `which`).
COPY --from=tools /out/ /usr/local/bin/

# Pre-fetch Nuclei templates. Nuclei ships no templates; without this the
# Nuclei stage of every scan fails with no output. This must sit ABOVE the
# INSTALL_EXPLOIT_TOOLS ARG: a changed build-arg invalidates every RUN after
# its declaration, so placed below it, toggling the exploit tools would
# re-download all ~14k templates.
RUN nuclei -update-templates

# ---- Kali tool sets --------------------------------------------------------
# The curated categories: information-gathering, web and vulnerability. This is
# what puts whatweb, nikto, wafw00f and the rest of these categories on PATH, so
# the engines (and the /engines catalog) find them. It is several GB and the
# first build is slow. Kali rolling moves, so the exact tool versions are
# whatever Kali ships on build day; every engine checks its tool's version at
# runtime, so a drifted version is reported, never guessed.
#
# Placed below the Nuclei template fetch (so toggling this never re-downloads
# templates) and above the exploit tools and the Python layers (so a change to
# the app or its requirements never rebuilds this heavy layer). For a slim image
# without the Kali sets:  docker compose build --build-arg INSTALL_KALI_TOOLS=false
# — the three engines then simply report as unavailable.
ARG INSTALL_KALI_TOOLS=true
RUN if [ "$INSTALL_KALI_TOOLS" = "true" ]; then set -eux; \
        apt-get update; \
        apt-get install -y \
            kali-tools-information-gathering \
            kali-tools-web \
            kali-tools-vulnerability; \
        rm -rf /var/lib/apt/lists/*; \
        whatweb --version; nikto -Version 2>&1 | head -1; wafw00f --version; \
    else echo "INSTALL_KALI_TOOLS=false — slim image; whatweb/nikto/wafw00f will show as unavailable"; fi

# ---- optional: operator-driven exploit/verification tools ------------------
# Off by default to keep the image slim. Metasploit (~2 GB, bundles its own
# Ruby) and OWASP ZAP (needs a JRE) are heavy and have a wider footprint, so
# they are opt-in. When enabled, the ExploitExecutor discovery (`which
# msfconsole` / `which zap.sh`) finds them with no code change, and an operator
# launch produces a real verdict instead of a "not found" result.
#   Enable with:  docker compose build --build-arg INSTALL_EXPLOIT_TOOLS=true
#   or set ELUCETIC_INSTALL_EXPLOIT_TOOLS=true in your .env and `docker compose build`.
ARG INSTALL_EXPLOIT_TOOLS=false
RUN if [ "$INSTALL_EXPLOIT_TOOLS" = "true" ]; then set -eux; \
        apt-get update; \
        apt-get install -y --no-install-recommends \
            curl gnupg apt-transport-https default-jre-headless; \
        # Metasploit Framework — Rapid7 omnibus installer (adds the apt repo
        # and installs the self-contained package, Ruby included).
        curl -fsSL https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb \
            -o /tmp/msfinstall; \
        chmod 755 /tmp/msfinstall; \
        /tmp/msfinstall; \
        # OWASP ZAP — headless, run via `zap.sh -cmd`.
        curl -fsSL https://github.com/zaproxy/zaproxy/releases/download/v2.17.1/ZAP_2.17.1_Linux.tar.gz \
            -o /tmp/zap.tar.gz; \
        mkdir -p /opt/zap; \
        tar -xzf /tmp/zap.tar.gz -C /opt/zap --strip-components=1; \
        ln -sf /opt/zap/zap.sh /usr/local/bin/zap.sh; \
        rm -rf /tmp/msfinstall /tmp/zap.tar.gz /var/lib/apt/lists/*; \
        msfconsole --version; zap.sh -version || true; \
    else echo "INSTALL_EXPLOIT_TOOLS=false — skipping Metasploit/ZAP (default slim image)"; fi

# Python dependencies in an isolated venv. Deliberately BELOW the exploit-tools
# layer: editing requirements.txt then rebuilds only this cheap layer and the
# app code, never the multi-GB Metasploit/ZAP install above it.
RUN python3 -m venv /opt/venv && /opt/venv/bin/pip install --upgrade pip
COPY requirements.lock /app/requirements.lock
RUN /opt/venv/bin/pip install -r /app/requirements.lock

# Application code.
WORKDIR /app
COPY elucetic/ /app/elucetic/
COPY frontend/ /app/frontend/
COPY wordlists/ /app/wordlists/
COPY VERSION /app/VERSION
RUN mkdir -p /app/data

# gowitness finds the system chromium instead of downloading its own.
ENV GOWITNESS_CHROME_PATH=/usr/bin/chromium

EXPOSE 8765
# Default command runs the API; the worker service overrides it in compose.
CMD ["uvicorn", "elucetic.main:app", "--host", "0.0.0.0", "--port", "8765", "--log-level", "warning"]
