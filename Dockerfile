# Pinned by digest (Dependabot keeps it current); the tag is kept for readability.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

# tzdata provides the /usr/share/zoneinfo database that /etc/localtime
# (bind-mounted from the host in docker-compose.yml) resolves against --
# without it, glibc silently stays on UTC regardless of what's mounted.
RUN apt-get update \
    && apt-get install -y --no-install-recommends tzdata \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
# The image installs Echidra as a package, so without this the `echidra`
# command (eg. `docker compose exec api echidra blocklist`) would keep its
# files in ~/.echidra; /app keeps logs/ on the echidra_logs volume.
ENV ECHIDRA_HOME=/app

COPY . .
RUN pip install --no-cache-dir .
RUN useradd --create-home --shell /bin/false echidra \
    && mkdir -p /app/logs \
    && chown -R echidra:echidra /app
USER echidra

# docker-compose.yml overrides this per-service (honeypot vs. API); running
# it standalone starts both together via the echidra CLI, same as
# `echidra start` outside a container.
CMD ["python", "-m", "echidra", "start"]
