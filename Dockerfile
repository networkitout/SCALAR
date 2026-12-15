# SCALAR container images (see README, "Install with Docker").
#   app     (default) daemon, web dashboard, CLI; runs as uid 10001 "scalar"
#   rsyslog           NetScaler syslog listener; binds 514/tcp, then drops to "syslog"
# Base images are pinned by digest; Python dependencies by hash (requirements.lock).

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
WORKDIR /src
RUN python -m venv /opt/scalar/venv
COPY requirements.lock ./
RUN /opt/scalar/venv/bin/pip install --require-hashes -r requirements.lock
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN /opt/scalar/venv/bin/pip install --no-deps --no-build-isolation .

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS app
RUN groupadd --system --gid 10001 scalar \
 && useradd --system --uid 10001 --gid 10001 --home-dir /var/lib/scalar --no-create-home \
        --shell /usr/sbin/nologin --comment "scalar service" scalar \
 && install -d -o 10001 -g 10001 -m 0700 /var/lib/scalar /var/lib/scalar-vault \
        /var/lib/scalar-key /export \
 && install -d -o 10001 -g 10001 -m 0750 /etc/scalar /var/log/scalar /run/scalar
COPY --from=build /opt/scalar/venv /opt/scalar/venv
# Explicit modes: COPY keeps the checkout's bits, which a umask like 007 strips of o+r.
COPY --chmod=0644 deploy/docker/config.docker.yaml /opt/scalar/config.docker.yaml
COPY --chmod=0755 deploy/docker/init.sh /usr/local/bin/scalar-docker-init
COPY --chmod=0755 deploy/docker/initdb/ /opt/scalar/initdb/
ENV PATH=/opt/scalar/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SCALAR_VAULT_KEY_FILE=/var/lib/scalar-key/scalar.vault-key \
    SCALAR_DB_PASSWORD_FILE=/run/scalar-db/db_password \
    SCALAR_WATCHDOG_SEC=180
USER scalar
WORKDIR /var/lib/scalar
ENTRYPOINT ["scalar"]
CMD ["--config", "/etc/scalar/config.yaml", "daemon"]
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD ["scalar", "--config", "/etc/scalar/config.yaml", "health"]

FROM app AS rsyslog
USER root
RUN apt-get update \
 && apt-get install -y --no-install-recommends rsyslog \
 && rm -rf /var/lib/apt/lists/* /etc/rsyslog.d/* \
 && if id syslog >/dev/null 2>&1; then usermod -u 10002 -g 10001 syslog; \
    else useradd --system --uid 10002 --gid 10001 --no-create-home \
        --shell /usr/sbin/nologin syslog; fi
COPY --chmod=0644 deploy/docker/rsyslog.conf /etc/rsyslog.conf
COPY --chmod=0755 deploy/docker/rotate-quarantine.sh /usr/local/bin/scalar-rotate-quarantine
COPY --chmod=0755 deploy/docker/rsyslog-entrypoint.sh /usr/local/bin/scalar-rsyslog
WORKDIR /
ENTRYPOINT ["/usr/local/bin/scalar-rsyslog"]
CMD []
HEALTHCHECK NONE
