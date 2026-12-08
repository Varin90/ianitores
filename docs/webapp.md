# Apache/Django webapp

Implemented on Ubuntu 26.04, using Python/Django, Apache with mod_wsgi, plain CSS,
server-rendered forms and local SVG icons. No JavaScript, frontend build system,
separate application server or worker container is required. The interface follows
the approved dark design and ghostlike Roman doorway logo.

The supervised controller delivers database-owned bundles over private mutual TLS
to the stateless daemon. The UI records accepted/applied revisions and observed
states for the current daemon boot. See [API v2](api/daemon-v2.md) for snapshot,
resynchronization and backup recovery rules. The complete pipeline is exercised
with actual Apache forms, generated client profiles and OpenVPN traffic.

## First local setup

From the repository root in PowerShell, with the existing Docker Engine:

```powershell
docker compose -f dockers/compose.yaml build
$webSecrets = Join-Path (Get-Location) 'agents_files/runtime/secrets'
New-Item -ItemType Directory -Force $webSecrets | Out-Null
docker run --rm --user 0:0 --network none --mount "type=bind,source=$webSecrets,target=/secrets" ianitores-webapp:development init-secrets --directory /secrets --hostname localhost
# Provision dedicated control certificates as described in docs/daemon.md before Compose commands.
docker compose -f dockers/compose.yaml run --rm --no-deps webapp bootstrap-admin --username admin
docker compose -f dockers/compose.yaml up -d webapp openvpn
```

The bootstrap command prompts for a password of at least 12 characters and applies
Django's password validation. No default administrator/password is shipped. A
`--password-file` option supports explicitly mounted automation secrets; never
pass a password directly on the command line. Bootstrap refuses to create another
administrator once one exists; additional accounts are managed in Administration.

Open `https://localhost:8443`. Both components are started; no VPN runs until requested.
The initial UI contains no demonstration accounts, instances or fabricated live
metrics. Create an instance to see its generated configuration, then add VPN users
and groups to grant access and issue device profiles.

`init-secrets` creates exactly these files and refuses to overwrite an existing set:

- `data-encryption.key`: 32 raw random bytes, not text/base64. Required to decrypt
  persistent PKI/bundles and derive the separate Django signing key.
- `webapp-server.crt` and `webapp-server.key`: a 30-day self-signed development
  browser certificate/key for the chosen hostname. Supply trusted browser TLS
  certificates for a production deployment. Local trust is an operator decision;
  the application and healthcheck do not disable certificate verification.

When run as root, provisioning assigns directory/files to UID/GID 10001, with
directory mode 0700 and file mode 0600. This supports Linux file-backed Compose
secret mounts; Docker Desktop additionally uses Windows filesystem access rules.
If provisioning manually, ensure UID 10001 can read its assigned secrets, and keep
CA signing keys/control credentials separate. The webapp mounts its browser TLS pair, data key, control CA and client TLS pair.
It does not mount the daemon server key or control CA signing key.

The named webapp_data volume is initialized for UID 10001 by the Dockerfile.
The running container needs no capabilities, uses a read-only root and writable
`/tmp` and `/run/ianitores` tmpfs mounts. Apache/mod_wsgi runs as UID 10001, serves
HTTPS on 8443, and serves `/static/` directly. Its loopback-only HTTP listener on
127.0.0.1:8080 permits only `/health/`; the same path is denied on browser HTTPS.
Health checks migrated database tables through Apache/Django, independently of
the daemon. Apache owns WSGI lifecycle. The Python entrypoint supervises Apache and the
controller together; an unexpected exit of either stops the container for restart. Docker init forwards signals and reaps children. Startup runs migrations
and clears expired sessions/throttle records before starting Apache.

## Database selection

SQLite is the default, at `/var/lib/ianitores/ianitores.sqlite3`, on webapp_data.
There is no SQLite container. MySQL uses the existing optional official image:

1. Provision `mysql-app-password` and `mysql-root-password` files under the ignored
   secret directory, with distinct strong values and appropriate read permissions.
2. Merge `dockers/compose.mysql.yaml` into every database-dependent command.
3. Bootstrap the administrator against MySQL, then start `webapp` and its MySQL
   dependency and `openvpn`.

```powershell
docker compose -f dockers/compose.yaml -f dockers/compose.mysql.yaml run --rm webapp bootstrap-admin --username admin
docker compose -f dockers/compose.yaml -f dockers/compose.mysql.yaml up -d webapp openvpn
```

Existing SQLite data is not transferred by changing the driver. Database transfer
remains future work. Back up the database consistently and preserve the external
data key separately: neither the database nor generated files can replace a lost
encryption key. For SQLite, stop writes or use SQLite's backup API; do not copy a
database while ignoring its live journals. Restore/upgrade rehearsals remain part
of release acceptance.

## Interface and permissions

The six areas are Overview, Instances, VPN users, Groups, Activity, Administration.
Instances use a searchable list with a detail panel and Status, Configuration,
Access and Certificates tabs. The layout stacks on small screens. Forms use CSRF
protection, escaped templates, visible focus, labels and server-side validation.
The app uses HTTPS-only HttpOnly session/CSRF cookies, strict SameSite cookies,
Argon2 password hashing, POST logout, account-based login throttling, no-store
dynamic responses and restrictive browser headers/CSP. Apache writes no access
paths/request bodies to logs. Browser TLS supports TLS 1.2/1.3.

| Management role | Access |
| --- | --- |
| Viewer | Inspect configuration/status metadata, VPN users/groups and audit activity |
| Operator | Viewer access plus instance changes, grants, device issuance/revocation |
| Administrator | Operator access plus management accounts and private server-bundle export |

Management accounts and VPN users are separate models. Disabled management
accounts cannot log in; management role changes take effect on subsequent requests.
Administrators cannot disable/demote themselves. CLI password recovery uses Django's
`manage changepassword USERNAME` command. The first bootstrap is CLI-only.

## Generated files and PKI

Creating an instance validates its endpoint, published UDP port, RFC 1918 subnet,
destination/DNS policy, client limit and keepalive. Port/subnet/interface and
cross-instance destination collisions are checked under one database mutation
lock. Instances start with desired `stopped`, observed `unknown`. User-facing
start/stop/restart/retire actions record desired revisions after confirmation;
the controller delivers them to the live daemon. Retiring keeps a tombstone/history and releases its
port reservation; the UUID cannot be reused.

Every configuration/action/CRL revision stores a Bundle row with manifest and
encrypted runtime files. The files are:

| File | Content |
| --- | --- |
| `server.conf` | Typed OpenVPN UDP/IPv4 TUN options and relative PKI paths |
| `ca.crt` | Per-instance public issuing CA certificate |
| `server.crt`, `server.key` | Server-auth certificate and private key |
| `crl.pem` | Signed full CRL, retaining every revoked device serial |

The version 1 manifest records bundle version, instance UUID, revision, desired state,
restart ID, network policy and each file's name/size/SHA-256/mode/private flag.
The receiver runs the supplied OpenVPN configuration with this bundle directory
as cwd and validates policy, directives, paths, signatures and boot/session revisions.
There are no arbitrary configuration uploads, scripts/plugins, shell execution,
compression, DCO or full-tunnel settings. Host/container route overlap checks
requiring runtime knowledge remain the daemon/operator's responsibility.

PKI uses per-instance ECDSA P-256 authorities, directly issued server/client
certificates, certificate purposes and signed CRLs. Server certificates last up
to one year and CRLs up to seven days. The Certificates tab provides manual CRL
renewal; automatic renewal and server-certificate rotation remain future work.
Expired trust prevents new start/restart requests and profile issuance. Renew
CRLs before expiry; the current daemon separately enforces trust expiry on its
accepted material, including during controller outages.

CA signing keys, server keys and all bundle file contents are encrypted using
authenticated Fernet encryption with a data-key-derived key; they live in the
database. The CA private key is never included in an exported runtime bundle.
Bundle metadata and ordinary configuration settings are stored as readable JSON.
No instance files are automatically written to persistent webapp filesystem paths.

Enabled users with a group grant can receive a separate device `.ovpn` profile.
Client private keys are created only for that authenticated download and are not
stored; certificates/serials/revocation history are stored. A lost download must
be revoked and reissued. Removing the last effective grant or disabling the VPN
user revokes affected devices and generates updated full CRLs/bundles in the same
transaction. Existing revocations are never removed by re-enabling a user.
Once applied, a new CRL restarts only the affected instance and disconnects its
clients, preventing revoked sessions from remaining active.

The Configuration tab previews only `server.conf`. Administrators can explicitly
download a private ZIP; its contents must be protected. Inspection without private
key output is also available through the running container:

```powershell
docker compose -f dockers/compose.yaml exec webapp ianitores-webapp inspect-bundle --instance INSTANCE_UUID
```

## Configuration and validation

### Database credential bootstrap (implementation in progress)

Standalone webapp startup now accepts `IANITORES_MAIN_SECRET`: canonical URL-safe
base64 encoding of 32 randomly generated bytes, supplied externally as ENV. With
no external data-key input, startup runs a separate migration/bootstrap process,
atomically creates or unlocks the encrypted installation vault, and exports its
data key and browser/controller TLS files under `/run/ianitores/credentials`.
Keep `/run/ianitores` on private writable tmpfs owned by UID10001. Apache/controller
children receive runtime credentials without inheriting MAIN_SECRET. Wrong/missing
input, corrupt vault records and incompatible hostname changes fail startup rather
than replace identities. Generated browser trust must be explicitly installed by
the operator; the public `browser-ca.crt` is available in that runtime directory.

Browser and control CAs are separate; generated leaves have90day validity, correct
SAN/purpose and strict TLS identifiers. Automatic renewal is still pending.
Enrollment is available from Administration; register the configured daemon and
supply its ID, webapp URL/public trust and shared init token to its deployment.
Standard Compose now passes MAIN_SECRET and INIT_TOKEN from the host ENV/.env.
External browser/daemon certificate-key path ENV options and mounts are removed.

This application has no legacy installations to migrate. No credential-file import
command is provided. Combining MAIN_SECRET and DATA_KEY_FILE on normal startup is
rejected. A populated database missing its vault also fails closed rather than
silently replacing encryption identities; local data is never automatically deleted.

`webapp/tests/bootstrap_probe.py` runs inside the image to exercise actual Apache
HTTPS bootstrap/restart, lost-runtime reconstruction, rejected secrets/hostname
changes, private file modes, concurrent bootstrap and clean shutdown. Vault
tests are included in the normal `control` suite. Enrollment and persistent pairing are implemented for the single configured daemon. Durable VPN snapshots,
multi-daemon delivery and lifecycle renewal remain unfinished stages.

### Other deployment settings

Runtime variables: `IANITORES_PUBLIC_URL` (HTTPS origin, default
`https://localhost:8443`), generated browser TLS,
`IANITORES_MAIN_SECRET` and `IANITORES_INIT_TOKEN`, `IANITORES_DB_DRIVER`, `IANITORES_SQLITE_PATH`,
`IANITORES_ALLOWED_UDP_PORTS` (default 1194-1203), and the MySQL host/database/user/
password-file settings already declared in the override. Apache listener ports
are fixed internally; Compose changes the published browser port.

Compose sets `IANITORES_DAEMON_DELIVERY=1` to supervise the controller alongside
Apache. Standalone image runs default to disabled for independent inspection.
`IANITORES_DAEMON_URL` defaults to `https://openvpn:9443`; the controller consumes
internally managed control credentials and the issued peer token from the DB.
The client verifies server TLS and forbids redirects
and proxies. Delivery errors leave work pending and mark runtime state unknown.
The controller persists sequence, current boot, last contact and latest error;
Instance rows persist accepted/applied revisions, boot, observation time and error.

Build-time dependencies use Ubuntu's maintained package set, without pip or host
installation. Verified packages: Apache 2.4.66-2ubuntu2.9, mod_wsgi 5.0.2-1build2,
Django 5.2.9-0ubuntu4.3, cryptography 46.0.5-1ubuntu2.2, Argon2 25.1.0-2,
and MySQLdb 1.4.6-2build8. Immutable image/package pins remain release work.

```powershell
# SQLite tests: validation, generated files/PKI, encryption, roles, CSRF,
# grants/revocation, escaped pages, exports, login throttling and tombstones.
docker run --rm --read-only --cap-drop ALL --tmpfs /tmp:mode=1777 -e DJANGO_SETTINGS_MODULE=ianitores.testsettings ianitores-webapp:development manage test control --noinput

# Existing host Python orchestrates isolated Docker resources; no host packages.
python webapp/tests/container_smoke.py
python webapp/tests/mysql_smoke.py
python dockers/tests/pipeline_smoke.py
```

The Apache test uses disposable secrets/database storage, validates HTTPS without
an insecure bypass, exercises real forms/downloads/static MIME types, inspects
generated configuration after restart, and cleans its container/volume. The MySQL
test runs the same workflow suite against official mysql:8.4 with temporary
credentials and no published port. Those component tests run independently of
the daemon. The pipeline test additionally proves real webapp-to-daemon delivery,
OpenVPN connectivity, controller outage, restart resync, revocation, stop/retire
and temporary daemon storage. Production restore and release acceptance remain
outstanding; see the mandatory recovery constraints in the API guide.

References: [Django with Apache/mod_wsgi](https://docs.djangoproject.com/en/5.2/topics/install/),
[Django deployment checks](https://docs.djangoproject.com/en/5.2/ref/checks/),
[Apache listeners](https://httpd.apache.org/docs/2.4/bind.html).
