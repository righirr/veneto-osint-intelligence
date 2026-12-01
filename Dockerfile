# Veneto - OSINT seed discovery. Python stdlib backend: no pip install step.
# dnsutils (dig/host/nslookup) and whois are the only OS packages added.
FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends dnsutils whois ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Runtime data (SQLite, settings, plugins, custom sources, log, login) lives in the
# ./data bind mount - see docker-compose.yml.
ENV DATA_DIR=/app/data \
    PORT=8450 \
    HOST=0.0.0.0 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# RELEASE_NOTES.md feeds the About page
COPY *.py login.html RELEASE_NOTES.md ./
COPY sources/ ./sources/
COPY static/ ./static/

RUN useradd --create-home --uid 1000 --shell /usr/sbin/nologin appuser \
    && mkdir -p /app/data \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 8450

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8450/healthz', timeout=3)"

CMD ["python3", "server.py"]
