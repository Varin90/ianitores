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

After configuring the ENV inputs described below and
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

UDP/TCP ports `1194-1203` are reserved for VPN instances and published on all IPv4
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

## Credentials and first daemon enrollment

Supply independent, random256bit URL-safe base64 IANITORES_MAIN_SECRET and
IANITORES_INIT_TOKEN in deployment ENV (or the Compose host .env). MAIN_SECRET is
webapp-only; INIT_TOKEN is shared with the initially unprovisioned daemon. Neither
is an administrator password. MySQL additionally uses its application/root password
file secrets under ignored agents_files/runtime/secrets, as in compose.mysql.yaml.

Start MySQL when selected, then start the webapp. Bootstrap an administrator using
its bootstrap-admin command; no default account exists. Browser TLS and separate
control authority/client credentials are generated into the encrypted DB and
exported to webapp tmpfs. The browser certificate uses a generated local authority;
trust its public CA explicitly or use the planned authenticated certificate import.
No external browser/daemon TLS certificate/key path ENV options or mounts remain.

In Administration, select Register daemon. This release has one configured daemon
origin (IANITORES_DAEMON_URL, default https://openvpn:9443). Registration cannot select
arbitrary destinations. Copy the daemon ID and public CA configuration shown there
to the daemon's deployment: IANITORES_DAEMON_ID, IANITORES_WEBAPP_URL and
IANITORES_WEBAPP_CA_B64. The shared INIT_TOKEN is supplied externally and never
redisplayed. The webapp URL must be reachable and covered by its certificate;
https://webapp:8443 works on the standard Compose network. Start/recreate the
unprovisioned daemon after setting these values. Generated HTTPS requires this
explicit public CA trust; system-trusted HTTPS can omit the CA override.

The daemon initiates verified HTTPS enrollment; redirects/proxies are disabled.
The webapp returns a random unique peer token, daemon server pair and public
control trust. The daemon atomically saves its owner/pairing under
/var/lib/ianitores-daemon in the container writable layer and confirms using the
unique token. A confirmed registration rejects INIT_TOKEN. Same-attempt pending
retries are idempotent; another enrollment attempt cannot replace the pairing.
Normal control requests require the unique token and mTLS. No bootstrap listener
exists on the daemon. API/DB remain private; only browser HTTPS and VPN UDP are
published. Apache passes bearer authorization to Django for enrollment.

Restart of the same daemon reuses the saved owner/token regardless of changed
ENV; corrupt/incomplete pairing fails closed. Removing the container loses its
identity; there is no automatic re-pairing of an already provisioned registration.
An explicit administrator replacement/recovery workflow is still pending. Keep
this distinction in mind when Compose recreates containers for an image upgrade.
Do not delete preview data or database/root secrets as an upgrade step.

Enrollment is bounded/throttled and secrets are excluded from request/error logs.
Unique daemon credentials persist with0700directory/0600files. The daemon retains
NET_ADMIN only and no-new-privileges; its root is writable for pairing storage.
Webapp root remains read-only. Automatic TLS/token rotation, multi-daemon routing
remain unfinished. Durable VPN snapshots/offline restart are implemented separately
from pairing persistence.

## Persistent data and upgrades

The webapp/database owns management intent. The daemon retains its enrollment identity
inside its writable container layer. It has no
`daemon_data` mount. Accepted files and security history persist as one private
snapshot under `/var/lib/ianitores-daemon/snapshots`; temporary process files use
`/run/ianitores` tmpfs. Restart restores eligible VPNs without management, retaining
stopped/deleted/revoked intent. Removing/recreating the container loses both pairing
and snapshots, requiring approved operator recovery. Existing old
daemon volumes are not automatically deleted during upgrade; protect/dispose
of any historical private snapshots deliberately. v1 clients must migrate to v2.
Webapp startup applies migration 0003 for controller/observation state.

Back up the DB consistently and preserve its external encryption key separately.
Follow [explicit recovery rules](api/daemon-v2.md#restart-and-backup-recovery)
before restoring a backup; retained daemon history detects a stale DB across normal
restarts, but losing/rolling back both histories loses that protection.
Automated safe restore/transfer is not implemented.

## Release prerequisites

Pin both application build stages, runtime images, and MySQL to tested patch
versions and digests before release. Add bounded Docker log retention and measured
resource limits during M5. Validate both Compose modes on a fresh Linux host,
including actual client traffic, daemon isolation, privilege dropping, certificate
revocation, graceful shutdown, and restore. Keep Dockerfiles in their respective
component directories; keep release/operator instructions in `docs/`.
