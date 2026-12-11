# Apache/Django webapp

Implemented on Ubuntu 26.04, using Python/Django, Apache with mod_wsgi, plain CSS,
server-rendered forms and local SVG icons. No JavaScript, frontend build system,
separate application server or worker container is required. The interface follows
the approved dark design and ghostlike Roman doorway logo.

The supervised controller delivers database-owned bundles over private mutual TLS
to the daemon's durable accepted-state replica. The UI records accepted/applied revisions and observed
states for the current daemon boot. See [API v2](api/daemon-v2.md) for snapshot,
resynchronization and backup recovery rules. The complete pipeline is exercised
with actual Apache forms, generated client profiles and OpenVPN traffic.

## First local setup

Use the existing Docker Engine from the repository root. Supply and preserve
IANITORES_MAIN_SECRET and IANITORES_INIT_TOKEN in deployment ENV before these commands.
Each is an independent canonical URL-safe base64 encoding of 32 random bytes;
MAIN_SECRET is management-only, INIT_TOKEN is shared for first enrollment.

```powershell
docker compose -f docker/compose.yaml build
docker compose -f docker/compose.yaml run --rm --no-deps webapp bootstrap-admin --username admin
docker compose -f docker/compose.yaml up -d webapp
# Register daemon in Administration, then supply its ID and public HTTPS trust in deployment ENV.
docker compose -f docker/compose.yaml up -d openvpn
```

The administrator command prompts for a password of at least 12 characters with
Django validation. No default administrator/password is shipped. Automation may use
an explicitly mounted --password-file; do not put passwords in command arguments.
After the first administrator, manage accounts in Administration.

The DB vault generates browser/control TLS and exports private runtime files with
directory0700/file0600 permissions. External browser/daemon TLS pair mounts are not
required. Trust the generated public browser CA explicitly; TLS verification stays
enabled. See [deployment](deployment.md) for daemon enrollment ID/trust inputs.

Open https://localhost:8443. There are no demonstration accounts or VPN instances.
Create an instance, VPN users and group grants, then issue separate device profiles.
Ten basic fields stay visible; Advanced Options is collapsed by default.

SQLite uses the named webapp_data volume owned by UID10001. Apache/mod_wsgi runs
without capabilities on a read-only root, with /tmp and /run/ianitores tmpfs.
HTTPS is 8443; loopback8080 health checks traverse Apache/Django and migrated DB
independently of daemon connectivity. Startup initializes credentials and migrations.
The parent supervises Apache/controller and exits if either fails; Docker init
forwards signals and reaps children. Private runtime files are reconstructed from
DB credentials on restart. The daemon has no management DB or MAIN_SECRET access.
## Database selection

SQLite is the default, at `/var/lib/ianitores/ianitores.sqlite3`, on webapp_data.
There is no SQLite container. MySQL uses the existing optional official image:

1. Provision `mysql-app-password` and `mysql-root-password` files under the ignored
   secret directory, with distinct strong values and appropriate read permissions.
2. Merge `docker/compose.mysql.yaml` into every database-dependent command.
3. Bootstrap the administrator against MySQL, then start `webapp` and its MySQL
   dependency and `openvpn`.

```powershell
docker compose -f docker/compose.yaml -f docker/compose.mysql.yaml run --rm webapp bootstrap-admin --username admin
docker compose -f docker/compose.yaml -f docker/compose.mysql.yaml up -d webapp openvpn
```

Existing SQLite data is not transferred by changing the driver. Back up the
database consistently and preserve the external
MAIN_SECRET separately: neither the database nor generated files can replace a lost
encryption key. For SQLite, stop writes or use SQLite's backup API; do not copy a
database while ignoring its live journals.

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

Creating an instance validates its endpoint, published UDP/TCP port, RFC 1918 subnet,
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
| `server.conf` | Typed OpenVPN UDP/TCP TUN options, optional IPv6 and relative PKI paths |
| `ca.crt` | Per-instance public issuing CA certificate |
| `server.crt`, `server.key` | Server-auth certificate and private key |
| `crl.pem` | Signed full CRL, retaining every revoked device serial |
| `dh.pem` | Optional finite-field DH parameters when explicitly configured |
| `tls-auth.key` | Optional private control-channel authentication key for explicit digest selection |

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
renewal.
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
docker compose -f docker/compose.yaml exec webapp ianitores-webapp inspect-bundle --instance INSTANCE_UUID
```

## Configuration and validation

### Database credential bootstrap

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
SAN/purpose and strict TLS identifiers.
Enrollment is available from the administrator Daemons page; register each daemon and
supply its ID, webapp URL/public trust and shared init token to its deployment.
Standard Compose now passes MAIN_SECRET and INIT_TOKEN from the host ENV/.env.
External browser/daemon certificate-key path ENV options and mounts are removed.

Runtime root and controller TLS paths are fixed; obsolete file ENV overrides and
the development secret-generation command are removed. Operational rewrap,
bootstrap-token coordination and peer-token rotation are described in
[deployment secret operations](secret-operations.md). A populated database missing its vault also fails closed rather than
silently replacing encryption identities; local data is never automatically deleted.

`webapp_tests/bootstrap_probe.py` runs inside the image to exercise actual Apache
HTTPS bootstrap/restart, lost-runtime reconstruction, rejected secrets/hostname
changes, private file modes, concurrent bootstrap and clean shutdown. Vault
tests are included in the local `control_tests` suite. Enrollment, persistent pairing and
durable offline VPN snapshots are implemented for the single configured daemon.

### Other deployment settings

Runtime variables: `IANITORES_PUBLIC_URL` (HTTPS origin, default
`https://localhost:8443`), generated browser TLS,
`IANITORES_MAIN_SECRET` and `IANITORES_INIT_TOKEN`, `IANITORES_DB_DRIVER`, `IANITORES_SQLITE_PATH`,
`IANITORES_ALLOWED_UDP_PORTS` (default 1194-1203), and the MySQL host/database/user/
password-file settings already declared in the override. Apache listener ports
are fixed internally; Compose changes the published browser port.

The parent always supervises the controller alongside Apache for certificate
scheduling. Compose sets `IANITORES_DAEMON_DELIVERY=1` to enable daemon network
synchronization; standalone images default that delivery flag to disabled.
Certificate renewal and local browser/controller activation still run when daemon
delivery is disabled. Managed daemon trust transitions wait for actual delivery;
see [CA management](ca-management.md) for rollout order and outage recovery.
`IANITORES_DAEMON_URL` defaults to `https://openvpn:9443` for the fresh default
registration. Administrators approve further origins on the Daemons page, bounded
by `IANITORES_CONTROL_ALLOWED_NETWORKS` and `IANITORES_CONTROL_ALLOWED_PORTS`;
see [daemon management](daemon-management.md). The controller consumes
internally managed control credentials and the issued peer token from the DB.
The client verifies server TLS and forbids redirects
and proxies. Delivery errors leave work pending and mark runtime state unknown.
Each daemon registration persists sequence, verified boot/address, last contact and latest error;
Instance rows persist accepted/applied revisions, boot, observation time and error.

Build-time dependencies use Ubuntu's maintained package set, without pip or host
installation. Verified packages: Apache 2.4.66-2ubuntu2.9, mod_wsgi 5.0.2-1build2,
Django 5.2.9-0ubuntu4.3, cryptography 46.0.5-1ubuntu2.2, Argon2 25.1.0-2,
and MySQLdb 1.4.6-2build8.

```powershell
# SQLite tests: validation, generated files/PKI, encryption, roles, CSRF,
# grants/revocation, escaped pages, exports, login throttling and tombstones.
$checkout = (Resolve-Path .).Path
docker run --rm --read-only --cap-drop ALL --tmpfs /tmp:mode=1777 --mount "type=bind,source=$checkout,target=/repo,readonly" -e PYTHONPATH=/repo/webapp/src:/repo/webapp_tests -e DJANGO_SETTINGS_MODULE=testsettings ianitores-webapp:development manage test control_tests --noinput

# Existing host Python orchestrates isolated Docker resources; no host packages.
python webapp_tests/container_smoke.py
python webapp_tests/mysql_smoke.py
python docker_tests/pipeline_smoke.py
```

The Apache test uses disposable secrets/database storage, validates HTTPS without
an insecure bypass, exercises real forms/downloads/static MIME types, inspects
generated configuration after restart, and cleans its container/volume. The MySQL
test runs the same workflow suite against official mysql:8.4 with temporary
credentials and no published port. Those component tests run independently of
the daemon. The pipeline test additionally proves real webapp-to-daemon delivery,
OpenVPN connectivity, controller outage, restart resync, revocation, stop/retire
and temporary daemon process storage. The API guide defines mandatory backup
recovery constraints.

## Selecting and deleting VPN users

VPN users has a reactive name, email and group filter. Administrators and operators
can check one or several users and select **Delete selected**. Checked users stay
selected when hidden by the filter; the selection status calls this out. Viewers
can filter the table but do not receive selection or deletion controls.

The next page lists the selected users and their groups and shows the number of
unrevoked device certificates affected. **Cancel** changes nothing. **Delete user**
or **Delete selected users** performs deletion only after this confirmation. The
confirmation is signed for those exact user IDs and expires after fifteen minutes;
up to 200 users can be selected in one operation. Expired confirmations require a
fresh selection. Both steps require authorization and CSRF validation.

Deletion removes the users from active lists and all groups, disables them and
revokes their remaining device certificates. Deleted user records and names are
retained for certificate and audit history; names cannot be reused. This is removal
of VPN identities from active management, not personal-data erasure. It does not
delete management accounts, groups, instances or other users.

User deletion, certificate revocation, affected CRLs/bundles and one audit event per
deleted user commit together. Errors roll back the entire selection. Repeating a
confirmed request does not duplicate deletion, audit events or bundle revisions.
Stale user/group editors and profile issuance cannot restore deleted access.

The success notice distinguishes database revocation from pending daemon delivery.
Updated CRLs can restart VPN instances and disconnect clients; offline daemons can
continue using their previous configuration until they reconnect. Use instance
observations and applied revisions to confirm enforcement. Deletion never removes
prior revocations, certificates or their historical user references.

## Deleting VPN groups

Administrators and operators can select **Delete group** from Groups & access or
the group editor. The confirmation page uses saved memberships and instance grants;
unsaved editor changes are not included. It lists users losing their final access
grant for each instance and the number of unrevoked device certificates affected.
Cancel leaves the saved group unchanged. Confirmation requires a CSRF-protected POST.

Deletion removes the group and its membership/grant links. Users, instances, public
device certificate records, credential history and audit history remain. A remaining
group granting the same access protects its users' certificates. Access is recalculated
under the control lock when deletion commits; a previously opened editor cannot save
the deleted group back into existence. Repeated deletion requests are harmless.

Final-grant certificate revocations, revised CRLs/bundles and the `vpn-group.deleted`
audit event commit together. Generation or audit failures roll the transaction back
and show a sanitized retry page. Deleting or recreating a group never reverses existing
revocations. The audit event records the administrator/operator and the deleted ID/name.

Database revocation does not mean every daemon has applied it. The success message
reports pending CRL delivery; use the affected instance pages to check current versus
applied revisions, observed state and errors. Updated CRLs can restart VPN instances
and disconnect clients. Offline daemons may keep accepting their prior configuration
until they reconnect. A delivery failure does not restore deleted grants.

References: [Django with Apache/mod_wsgi](https://docs.djangoproject.com/en/5.2/topics/install/),
[Django deployment checks](https://docs.djangoproject.com/en/5.2/ref/checks/),
[Apache listeners](https://httpd.apache.org/docs/2.4/bind.html).
