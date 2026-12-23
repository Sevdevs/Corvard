# syntax=docker/dockerfile:1
# Elucetic Forensics: API, worker and the forensic tools in one image.

# ---- Hayabusa (event-log threat hunting), built from source -----------------
# Pinned to the version and rules Elucetic's tests were run against.
FROM rust:1-bookworm AS hayabusa
ARG HAYABUSA_TAG=v4.4.0
ARG RULES_COMMIT=3616c6d2f84de96136e32c019025d62f8c1ff81b
RUN git clone --depth 1 --branch "${HAYABUSA_TAG}" https://github.com/Yamato-Security/hayabusa.git /src \
 && cd /src && cargo build --release --locked --ignore-rust-version \
 && mkdir -p /rules && cd /rules && git init -q \
 && git remote add origin https://github.com/Yamato-Security/hayabusa-rules.git \
 && git fetch -q --depth 1 origin "${RULES_COMMIT}" && git checkout -q FETCH_HEAD \
 && printf '%s (%s)\n' "$(git rev-parse --short HEAD)" "$(git log -1 --format=%cs)" > .elucetic-rules-version \
 && rm -rf .git

# ---- runtime ------------------------------------------------------------------
FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    ELUCETIC_INBOX_DIR=/inbox ELUCETIC_EVIDENCE_DIR=/evidence \
    ELUCETIC_DATA_DIR=/app/data ELUCETIC_VOL_CACHE_DIR=/cache/volatility \
    ELUCETIC_HAYABUSA_PATH=/usr/local/bin/hayabusa ELUCETIC_HAYABUSA_RULES_DIR=/opt/hayabusa/rules
COPY --from=hayabusa /src/target/release/hayabusa /usr/local/bin/hayabusa
COPY --from=hayabusa /rules /opt/hayabusa/rules
# Pango and fonts for the PDF report (WeasyPrint)
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-dejavu-core \
 && rm -rf /var/lib/apt/lists/*
COPY requirements.lock /app/requirements.lock
RUN pip install -r /app/requirements.lock \
 && python -c "import weasyprint; assert weasyprint.HTML(string='<p>ok</p>').write_pdf()[:5] == b'%PDF-'" \
 && vol --help >/dev/null \
 && hayabusa help | head -1 \
 && target-query --version
WORKDIR /app
COPY elucetic/ /app/elucetic/
COPY frontend/ /app/frontend/
COPY VERSION /app/VERSION
RUN mkdir -p /app/data /evidence /cache/volatility /inbox
EXPOSE 8770
CMD ["uvicorn", "elucetic.main:app", "--host", "0.0.0.0", "--port", "8770", "--log-level", "warning"]
