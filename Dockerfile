# Hermes Incident Commander - standalone watchdog container image
#
# Build:   docker build -t hermes-incident-commander .
# Run:     see docker-compose.example.yml and the "Docker" section of README.md
#
# The image runs the watchdog in observe-only mode by default. It has no
# shell access for the model (same as everywhere else - see SAFETY.md),
# runs as an unprivileged user, and needs no Docker socket.

FROM python:3.12-slim

LABEL org.opencontainers.image.title="hermes-incident-commander" \
      org.opencontainers.image.description="Autonomous SRE watchdog: detects, diagnoses and (allow-listed) remediates host incidents" \
      org.opencontainers.image.source="https://github.com/Lethe044/hermes-incident-commander" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin hermes

WORKDIR /opt/hermes-incident-commander
COPY pyproject.toml README.md LICENSE ./
COPY monitor ./monitor
COPY demo ./demo
COPY environments ./environments
RUN pip install . && rm -rf /root/.cache

USER hermes
WORKDIR /home/hermes
# Incident reports, history.jsonl, the SQLite index and escalation state
# all live here - mount a volume to keep them across container restarts.
RUN mkdir -p /home/hermes/.hermes/incidents
VOLUME ["/home/hermes/.hermes"]

EXPOSE 9877

# Healthy = the /metrics server answers and the last completed check is
# less than 10 minutes old (i.e. the poll loop isn't stuck).
HEALTHCHECK --interval=60s --timeout=5s --start-period=90s --retries=3 \
  CMD python -c "import time,urllib.request as u; t=u.urlopen('http://127.0.0.1:9877/metrics',timeout=4).read().decode(); v=[float(l.split()[1]) for l in t.splitlines() if l.startswith('hermes_watchdog_last_check_timestamp_seconds ')]; raise SystemExit(0 if v and time.time()-v[0] < 600 else 1)"

ENTRYPOINT ["hermes-ic-watchdog"]
CMD ["--metrics-host", "0.0.0.0", "--metrics-port", "9877"]
