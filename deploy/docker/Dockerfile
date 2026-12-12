FROM python:3.12-slim

LABEL org.opencontainers.image.title="decoy-kit beacon" \
      org.opencontainers.image.description="Self-hosted deception beacon: honeytokens, canary routes, tarpits" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . \
 && useradd --system --uid 10001 --home /nonexistent --shell /usr/sbin/nologin decoykit \
 && mkdir -p /var/log/decoy-kit && chown decoykit /var/log/decoy-kit

USER decoykit
EXPOSE 8080/tcp 5353/udp

HEALTHCHECK --interval=60s --timeout=5s --retries=3 \
  CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:8080' + os.environ.get('DECOYKIT_HEALTH_PATH','/_hc-change-me'), timeout=4)" || exit 1

ENTRYPOINT ["decoyctl", "-c", "/etc/decoy-kit/decoys.toml", "beacon"]
