FROM ubuntu:26.04 AS daemon-base

ENV DEBIAN_FRONTEND=noninteractive PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    PYTHONPATH=/usr/local/lib/ianitores
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 python3-aiohttp python3-cryptography openvpn iproute2 iptables ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/ianitores \
    && chmod 700 /run/ianitores
COPY src/ /usr/local/lib/ianitores/
COPY docker/ianitores-daemon /usr/local/bin/ianitores-daemon
RUN chmod 755 /usr/local/bin/ianitores-daemon
EXPOSE 9443/tcp
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s \
    CMD ["/usr/local/bin/ianitores-daemon", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/ianitores-daemon"]

# Opt-in qualification image. Do not ship the package runner until the
# restricted-runtime probes pass and the deployment model is approved.
FROM daemon-base AS spot-probe
COPY docker/spot-apt.conf /etc/apt/apt.conf.d/99ianitores
RUN printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d \
    && chmod 755 /usr/sbin/policy-rc.d \
    && apt-get update \
    && apt-get install -y --no-install-recommends python3-apt unattended-upgrades tzdata \
    && rm -f /etc/dpkg/dpkg.cfg.d/docker-apt-speedup \
    && mkdir -p /var/cache/ianitores-apt/tmp \
    && chmod 1777 /var/cache/ianitores-apt/tmp \
    && mkdir -p /etc/systemd/system /etc/needrestart/conf.d \
    && ln -sf /dev/null /etc/systemd/system/apt-daily.timer \
    && ln -sf /dev/null /etc/systemd/system/apt-daily-upgrade.timer \
    && printf '$nrconf{restart} = "l";\n' > /etc/needrestart/conf.d/ianitores.conf \
    && rm -rf /var/lib/apt/lists/*

FROM spot-probe AS spot-isolated
RUN mkdir -p /var/lib/ianitores-daemon && touch /etc/ianitores-isolated
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s \
    CMD ["/usr/bin/python3", "-P", "-m", "ianitores_daemon.launcher", "healthcheck"]
ENTRYPOINT ["/usr/bin/python3", "-P", "-m", "ianitores_daemon.launcher"]

# Disposable qualification only. The launcher checks read-only trust mounts.
FROM spot-isolated AS spot-writable
RUN touch /usr/local/ianitores-writable /var/log/dpkg.log \
    && cp -L /usr/bin/python3 /usr/local/bin/ianitores-bootstrap \
    && sed -i '1c#!/usr/local/bin/ianitores-bootstrap -P' /usr/local/bin/ianitores-daemon \
    && mv /usr/sbin/policy-rc.d /usr/local/bin/policy-rc.d \
    && ln -s /usr/local/bin/policy-rc.d /usr/sbin/policy-rc.d
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s \
    CMD ["/usr/local/bin/ianitores-bootstrap", "-P", "-m", "ianitores_daemon.launcher", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/ianitores-bootstrap", "-P", "-m", "ianitores_daemon.launcher"]

# Explicit deployment profile. The default ceiling and policy are check-only.
FROM spot-writable AS spot-install
RUN touch /usr/local/ianitores-install \
    && mkdir -p /var/lib/ucf /var/backups /var/lib/systemd \
    && cp /usr/share/keyrings/ubuntu-archive-keyring.gpg /usr/local/ubuntu.gpg \
    && rm /usr/local/bin/ianitores-bootstrap \
    && ln -s /usr/bin/python3 /usr/local/bin/ianitores-bootstrap
ENV IANITORES_UPDATE_CEILING=check

FROM spot-install AS spot-lifecycle
RUN touch /usr/local/ianitores-lifecycle
ENTRYPOINT ["/usr/local/bin/ianitores-bootstrap", "-P", "-m", "ianitores_daemon.lifecycle"]

FROM daemon-base AS production
