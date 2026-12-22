# PQ-Sentinel (pqenv) 0.3.0b3 - beta, not externally audited.
# Base image is tag-pinned, not digest-pinned.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --system --gid 10001 pqenv \
    && useradd --system --uid 10001 --gid pqenv --create-home --home-dir /home/pqenv pqenv \
    && mkdir -p /app /data \
    && chown -R pqenv:pqenv /app /data

WORKDIR /app

COPY pyproject.toml README.md LICENSE NOTICE ./
COPY pqenv ./pqenv

RUN pip install --no-cache-dir . \
    && chown -R pqenv:pqenv /app /data

USER pqenv
WORKDIR /data

EXPOSE 8443

# The probed port follows PQSENTINEL_HEALTH_PORT (set it when
# `serve --port` differs from 8443). The daemon speaks plaintext HTTP: publish
# it only on the host loopback, e.g. `docker run -p 127.0.0.1:8443:8443 ...`.
ENV PQSENTINEL_HEALTH_PORT=8443
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/api/v1/health' % int(os.environ.get('PQSENTINEL_HEALTH_PORT', '8443')), timeout=2)" || exit 1

ENTRYPOINT ["pqenv"]
CMD ["--help"]
