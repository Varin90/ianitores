FROM ubuntu:26.04

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app \
    DJANGO_SETTINGS_MODULE=ianitores.settings
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    apache2 libapache2-mod-wsgi-py3 python3-django python3-cryptography python3-argon2 python3-mysqldb ca-certificates openssl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 ianitores \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /app ianitores \
    && mkdir -p /var/lib/ianitores /run/ianitores /etc/ianitores \
    && chown 10001:10001 /var/lib/ianitores /run/ianitores \
    && chmod 700 /var/lib/ianitores /run/ianitores
COPY src/ /app/
COPY docker/apache.conf /etc/ianitores/apache.conf
COPY docker/ianitores-webapp /usr/local/bin/ianitores-webapp
RUN chmod 755 /usr/local/bin/ianitores-webapp
USER 10001:10001
EXPOSE 8443/tcp
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s CMD ["/usr/local/bin/ianitores-webapp", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/ianitores-webapp"]
