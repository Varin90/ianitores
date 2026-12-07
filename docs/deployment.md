# Deployment

Apache/Django and the Python daemon are connected through private mutual TLS.
The webapp supervises a controller loop that delivers complete database-owned
bundles; the daemon starts OpenVPN from restricted temporary files. See the
[webapp setup](webapp.md), [daemon operations](daemon.md) and [API v2](api/daemon-v2.md).
No default credentials are shipped. Full milestone/release acceptance remains open.

## Container base images

Both `webapp/Dockerfile` and `daemon/Dockerfile` use `FROM ubuntu:26.04`, as
requested. The webapp installs Apache/mod_wsgi, Python/Django and database/crypto
libraries; the daemon installs Python, OpenVPN and networking tools.
These packages belong inside the images, not on the development host.
Ubuntu 26.04 is listed in the [official Ubuntu image manifest](https://github.com/docker-library/official-images/blob/master/library/ubuntu).

The optional database continues to use the official `mysql:8.4` image; Ianitores
does not maintain a custom MySQL Dockerfile. Pin a tested Ubuntu image digest
alongside the runtime packages and Python dependencies during M1. The current
Ubuntu version tag selects the release but is not an immutable digest pin.

## Database selection

Default: `dockers/compose.yaml` defines the webapp and OpenVPN/daemon containers.
SQLite lives on the webapp's named volume; it has no separate container. Apache
and Django run together inside the webapp container using mod_wsgi.
The OpenVPN container runs OpenVPN and the Python daemon.

MySQL mode: merge `dockers/compose.mysql.yaml`. This adds the official MySQL service,
a private database network, password-file mounts, and webapp database settings.
An override keeps unused MySQL secrets out of the default two-container setup;
it also changes the application settings together with adding the database.
There is no separate profile flag to remember.

Syntax validation, available now, from the repository root:

```powershell
docker compose -f dockers/compose.yaml config --quiet
docker compose -f dockers/compose.yaml -f dockers/compose.mysql.yaml config --quiet
```

After provisioning browser/data secrets, dedicated control TLS pairs/CA and
bootstrapping the administrator:

```powershell
# SQLite
docker compose -f dockers/compose.yaml up --build -d webapp openvpn

# MySQL, as an alternative installation
docker compose -f dockers/compose.yaml -f dockers/compose.mysql.yaml up --build -d webapp openvpn
```

Selecting MySQL does not transfer existing SQLite data. M5 adds a validated
transfer procedure. The unused SQLite path/volume remains harmlessly present in
the merged configuration. Keep a single webapp replica in either mode initially.

## Host and network assumptions

Target Linux Docker Engine 28+ with Compose supporting `gw_priority` (Compose
2.33.1+ or a compatible newer release), `/dev/net/tun`, and IPv4 forwarding.
[Feature introduction and Engine requirement](https://github.com/docker/compose/releases/tag/v2.33.1).
Windows Docker
Desktop's Linux Engine has passed daemon API, real OpenVPN client, forwarding/NAT
and isolation tests. A separate Linux production-host acceptance run remains
outstanding. No host software installation or upgrade was required.
Webapp workflow tests pass against SQLite and MySQL. Its restricted Apache HTTPS
container passed forms/static/download/health/restart checks independently of the
daemon. The full pipeline also passes real Apache-to-daemon-to-OpenVPN traffic and recovery
checks; automated backup restore and production acceptance remain outstanding.

The web UI binds to `127.0.0.1:8443` by default and uses HTTPS. An operator can set
`IANITORES_WEB_BIND`, `IANITORES_WEB_PORT`, and `IANITORES_PUBLIC_URL` for intentional
remote access; update the browser-facing certificate and expected origin too.
Do not expose an unfinished application while implementing the milestones.

Apache terminates browser TLS on container port 8443 and hosts Django through
mod_wsgi. A loopback-only Apache listener on `127.0.0.1:8080` serves only the
database-backed health endpoint. Runtime paths use tmpfs; Apache and WSGI run as
UID 10001 with no capabilities. Its healthcheck traverses Apache, Django and the
migrated database. The daemon healthcheck is implemented as a
Python console entry point calling its restricted local Unix readiness socket.

UDP ports `1194-1203` are reserved for VPN instances and published on all IPv4
interfaces by default. Change `IANITORES_VPN_BIND` to restrict the host address.
Ports are fixed by Compose: the daemon validates assignments within this range.
Changing or expanding it requires matching Compose and daemon policy changes.
The API listens on container port 9443 and is never published to the host.

The internal control network is not the VPN egress network. `gw_priority` selects
the egress network explicitly. The daemon enforces firewall separation with default
deny on tunnel input/forwarding and explicit destination rules/NAT. Compose supplies
TUN and forwarding prerequisites. Only NET_ADMIN is retained; root OpenVPN children
and this capability set passed real traffic tests.
[Compose networking and device attributes](https://docs.docker.com/reference/compose-file/container-spec/).

## Secret provisioning contract for M1

The scaffold references ignored files under `agents_files/runtime/secrets/`:

| File | Purpose |
| --- | --- |
| `webapp-server.crt`, `webapp-server.key` | Browser HTTPS certificate/key, with the intended hostname |
| `control-ca.crt` | Public CA certificate for the separate control trust domain |
| `webapp-client.crt`, `webapp-client.key` | Controller client-auth certificate/key, DNS SAN ianitores-webapp; mounted only into webapp |
| `daemon-server.crt`, `daemon-server.key` | Server-auth certificate/key with DNS SAN `openvpn` |
| `data-encryption.key` | Exactly 32 raw random bytes, created by init-secrets or provisioned manually |
| `mysql-app-password` | Optional MySQL application password |
| `mysql-root-password` | Optional, separate MySQL root password, never mounted into the webapp |

The webapp implements init-secrets (local development TLS/data key) and CLI-only
bootstrap-admin. The daemon still requires operator-supplied control certificates
as described in its guide. Keep
the control CA signing key offline, outside the running containers. Browser TLS
uses its own trust arrangement; do not reuse VPN or control keys. Trust a local
development browser CA explicitly, rather than adding an insecure TLS bypass.
No deployment credentials are committed or preconfigured; tests use disposable PKI.

Compose secrets are file mounts in a local Compose deployment, not an encrypted
vault. Protect source-file permissions and backups; check that the webapp's UID
10001 can read only its assigned files. Do not rely on unsupported ownership
remapping of file-backed secrets. The webapp Dockerfile initializes
`/var/lib/ianitores` for UID 10001; fresh named-volume and restart checks passed.
[Compose secrets](https://docs.docker.com/compose/how-tos/use-secrets/).

Environment variables contain settings and secret paths, not passwords. Daemon
variables and healthcheck are implemented. Webapp browser TLS, database and data-key
variables and control delivery variables are implemented. The MySQL override uses the official image's
`MYSQL_PASSWORD_FILE` and `MYSQL_ROOT_PASSWORD_FILE` support. Changing these files
does not change passwords in an already-initialized database: rotate credentials
in MySQL and update consumers deliberately.
[Official image initialization behavior](https://github.com/docker-library/docs/blob/master/mysql/README.md).

## Persistent data and upgrades

Only the webapp/database owns persistent application state. The daemon has no
`daemon_data` mount and writes instance files only to `/run/ianitores` tmpfs.
Its restart starts empty and requires webapp/database redelivery. Existing old
daemon volumes are not automatically deleted during upgrade; protect/dispose
of any historical private snapshots deliberately. v1 clients must migrate to v2.
Webapp startup applies migration 0003 for controller/observation state.

Back up the DB consistently and preserve its external encryption key separately.
Follow [explicit recovery rules](api/daemon-v2.md#restart-and-backup-recovery)
before restoring a backup; a stateless daemon cannot detect a stale DB after both
have restarted. Automated safe restore/transfer is not implemented.

## Release prerequisites

Pin both application build stages, runtime images, and MySQL to tested patch
versions and digests before release. Add bounded Docker log retention and measured
resource limits during M5. Validate both Compose modes on a fresh Linux host,
including actual client traffic, daemon isolation, privilege dropping, certificate
revocation, graceful shutdown, and restore. Keep Dockerfiles in their respective
component directories; keep release/operator instructions in `docs/`.
