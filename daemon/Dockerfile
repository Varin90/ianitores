FROM ubuntu:26.04

ENV DEBIAN_FRONTEND=noninteractive PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    PYTHONPATH=/usr/local/lib/ianitores
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 python3-aiohttp python3-cryptography openvpn iproute2 iptables ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/lib/ianitores /run/ianitores \
    && chmod 700 /var/lib/ianitores /run/ianitores
COPY src/ /usr/local/lib/ianitores/
COPY docker/ianitores-daemon /usr/local/bin/ianitores-daemon
RUN chmod 755 /usr/local/bin/ianitores-daemon
EXPOSE 9443/tcp
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s \
    CMD ["/usr/local/bin/ianitores-daemon", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/ianitores-daemon"]
