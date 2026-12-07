# Database-owned credentials and daemon enrollment

Status: proposed implementation plan, 2026-12-08. This document changes no
application behavior, Compose mounts or running services. Current deployment
still uses external certificate/data-key files as documented in webapp.md and
daemon.md. User requested planning before implementation.

## Requested outcome and recommended decisions

The webapp initializes its own credentials on first startup and stores durable
credential material in SQLite/MySQL. Newly connected daemons obtain their control
credentials from the webapp. Certificates/private keys no longer need separate
host files. Keep Python, Apache, Ubuntu26.04, plain HTML/CSS and the two-component
deployment; add no broker, certificate service or worker container.

Recommended design: one external webapp initialization/unlock secret, an encrypted
database credential store, automatic first-start initialization, and distinct
revocable enrollment tokens for daemons. These are proposals; the user has not
yet selected the exact enrollment/rotation policy or authorized implementation.

The external root secret is required on every restart, despite its initialization
name. Storing both encrypted keys and their only decryption secret in the same DB
would not protect a stolen DB backup. Daemons must never receive this root secret.
Their scoped enrollment tokens are also external bootstrap inputs. Optional MySQL
connection credentials remain deployment inputs because DB access precedes reading
its credential store. All generated credential material is database-owned.

## Storage and key hierarchy

| Material | Durable location | Runtime recipients |
| --- | --- | --- |
| Initialization/unlock secret | Operator deployment configuration, outside DB | Webapp bootstrap only |
| Installation UUID, format version and random derivation salt | DB, public metadata | Webapp |
| Random 32-byte root data key, replacing data_key host file | DB, authenticated-encrypted under a wrapping key derived from initialization secret | Webapp runtime only |
| Browser HTTPS CA/certificate/key | DB; private keys encrypted under root | Apache runtime tmpfs; public CA may be distributed for trust |
| Control CA certificate/key | DB; signing key encrypted under root | Webapp issuer; only public CA sent to daemons |
| Controller client certificate/key | DB; private key encrypted under root | Webapp controller runtime tmpfs only |
| Each daemon's control server certificate/key | DB; private key encrypted under root | That daemon's runtime tmpfs only |
| Daemon enrollment token | Verifier in DB; raw value provisioned externally to that daemon | Enrollment authentication only |
| Instance PKI/bundles, observations and tombstones | DB, retaining existing encryption and history | Assigned daemon receives runtime bundle only |

Use the existing cryptography package and authenticated Fernet encryption. Derive
the wrapping key from a strictly validated, randomly generated secret with at least
256 bits of entropy using HKDF-SHA256 with versioned domain separation and the
stored salt. This input is not a user-selected password. Preserve separate domains
for database encryption, Django signing and controller identity. Rotation of the
external secret rewraps the same root key, preserving application identities and
avoiding re-encrypting every bundle. Root-key rotation is a separate operation.
The [cryptography KDF documentation](https://cryptography.io/en/latest/hazmat/primitives/key-derivation-functions/)
describes HKDF's intended cryptographic-key derivation role.

Moving the control CA signing key into encrypted DB storage enables automatic
issuance; it replaces the previous offline control-CA operational model. Browser
and control authorities remain separate. The privileged webapp can issue control
identities and already owns instance CAs; DB encryption does not protect against
a fully compromised running webapp.

## Proposed configuration

| Component | Variable | Purpose |
| --- | --- | --- |
| Webapp | IANITORES_INIT_SECRET | Required external high-entropy unlock input |
| Webapp | IANITORES_INIT_SECRET_FILE | Optional alternative to direct ENV injection; reject configuring both |
| Webapp | IANITORES_PUBLIC_URL | Browser hostname/SAN configuration, retained |
| Daemon | IANITORES_WEBAPP_URL | Verified enrollment HTTPS origin reachable from daemon |
| Daemon | IANITORES_DAEMON_ID | Stable UUID allocated in Administration |
| Daemon | IANITORES_ENROLLMENT_SECRET | Unique random token scoped to that daemon |
| Daemon | IANITORES_ENROLLMENT_SECRET_FILE | Optional alternative to direct ENV injection |
| Daemon | IANITORES_WEBAPP_CA_B64 | Public CA certificate for self-managed webapp HTTPS; unnecessary with system-trusted HTTPS |

Example values in future documentation must be placeholders, never working
credentials. Read ENV inputs at process startup; avoid secret CLI arguments,
image ENV/ARG instructions, query strings, logs and UI redisplay. The webapp parent
can remove the unlock input from child environments after writing the required
root key to private tmpfs; operator access to container configuration still exposes
direct ENV injection. Support the file alternative as well. Docker documents the
exposure tradeoff and scoped secret mounts in its
[Compose secrets guide](https://docs.docker.com/compose/how-tos/use-secrets/).

The initialization secret is not an administrator password or universal daemon
join credential. Management administrator bootstrap remains explicit with no
default account/password. No initialization secret is generated into public logs.

## Webapp first-start and restart sequence

1. Validate unlock input and DB configuration. Start a minimal bootstrap settings
   path that does not read the current external data_key file or expose HTTP.
   This is necessary because current settings.py reads DATA_KEY before migrations.
2. Apply migrations; serialize installation initialization using the existing DB
   ControlLock. Support SQLite and MySQL. Keep single-webapp deployment initially.
3. If installation state is absent, generate one installation UUID, salt, root
   key, browser HTTPS authority/leaf, control authority and controller identity.
   Save the entire initial set atomically with a completed/version marker. A crash
   before commit leaves no half-initialized installation; retries are idempotent.
4. If installation state exists, authenticate/decrypt it with the supplied unlock
   secret. Missing/wrong input, corrupt records or incomplete migration must fail
   closed. Never respond by generating replacement authorities or an empty DB.
5. Materialize browser TLS, controller TLS/trust and runtime root key under
   /run/ianitores, directory0700/files0600 owned10001. Apache and the controller
   consume these temporary files; no persistent generated credential directory.
   Use separate bootstrap settings/process and normal application settings so ORM
   access does not occur during Django application/settings import. Every normal
   process, including mod_wsgi, reads only the initialized runtime context.
6. Launch existing supervised Apache/controller processes. Health becomes ready
   after bootstrap and migrated application access; a missing daemon does not make
   the web UI unhealthy. Init/inspection/admin CLI commands use the same bootstrap
   service rather than each implementing a separate initialization flow.

Default browser certificate is automatically generated for configured names;
generation does not automatically establish browser trust. Also include an
admin-only certificate import/replacement path for an existing trusted certificate.
An internal enrollment hostname must be included in the generated certificate's
SANs; localhost alone is insufficient when the daemon calls https://webapp:8443.
Hostname changes require explicit certificate replacement, preserving old trust
until rollout is complete.

## Connecting a daemon

Administration gains a Daemons view with name, stable UUID, operator-approved
API origin/DNS names, enrollment state, last contact and revoke/replace actions.
It generates a unique random token and a copyable launch configuration once.
Store only a verifier of the high-entropy token; constant-time comparison, bounded
requests and throttling. Token possession authorizes only this daemon's enrollment,
never administrator access, another daemon, CA keys or database decryption.

The token remains revocable and reusable across authorized restarts because the
daemon has no persistent identity files. Calling it one-time and discarding it
would break unattended empty-container recovery. Replacing/expiring it requires
updating that daemon's deployment ENV/file. Its compromise permits impersonation
of that daemon; rotation and auditing are required operational controls.

```mermaid
sequenceDiagram
    participant O as Administrator
    participant W as Webapp and database
    participant D as New daemon
    O->>W: Register daemon and approved API origin
    W-->>O: Daemon ID, scoped token, public HTTPS CA and launch configuration
    O->>D: Configure enrollment inputs
    D->>W: Verified HTTPS enrollment with token and fresh boot UUID
    W->>W: Validate registration; store this boot's generated server credentials
    W-->>D: Own server certificate/key, public control CA, authorized controller identity
    D->>D: Store in tmpfs; start private mTLS API
    W->>D: Verify daemon identity and boot over mTLS
    W->>D: Push assigned DB-owned instance snapshot
    D-->>W: Accepted/applied observations
```

Enrollment is an outbound daemon request to a narrowly scoped Apache/Django HTTPS
endpoint. It avoids exposing a second, unauthenticated daemon bootstrap server.
Verify the webapp's TLS chain/hostname before sending the token. Use system trust
for publicly trusted HTTPS, or the public CA supplied through the administrator's
launch configuration for generated HTTPS. Do not fetch a CA from an unverified
endpoint and trust it or use verify=False. This uses the existing
[Python TLS verification facilities](https://docs.python.org/3/library/ssl.html).
The public CA is trust configuration, not another secret or private-key file.

Issue a server certificate for the registered daemon UUID and approved endpoint
names, recording its key encrypted in DB. Deliver only that daemon's pair, public
control trust and expected controller identity. Generate none of the keys from
tokens. The daemon keeps them only in tmpfs and proves possession through mTLS.
Snapshot delivery remains webapp-to-daemon; the webapp must be able to reach the
registered API origin, even when enrollment worked through outbound NAT.

Register each boot as pending; certificate response retries for the same boot are
idempotent and reuse its stored credentials. Mark a boot connected only after
the controller verifies the expected identity/boot by mTLS. Reject replacement
while the prior boot is reachable. For ordinary container restarts, proposed
recovery allows a pending replacement after the old API is unreachable for 30s,
at the unchanged administrator-approved origin only, followed by proof of the new
boot there. Address changes require explicit administrator action. This permits
unattended restart but is not distributed fencing of a partitioned old host;
automatic cross-host failover remains unsupported. A daemon's claimed
origin must not override its administrator-approved destination. Validate destination
scheme/ports, forbid redirects, reject metadata/link-local targets and provide
deployment-configured allowed management networks; intended private Docker/LAN
addresses must remain usable. This is a new privileged outbound-request surface.

After restart, a daemon waits for the webapp, reenrolls using its scoped token and
new boot ID, then receives the authoritative snapshot. Retry with bounded backoff.
Revoked enrollment is rejected on every new boot. For a live revoked daemon,
controller immediately stops sending bundles, rejects its credentials and requests
stop if reachable; locally retained valid VPNs on an unreachable host cannot be
remotely guaranteed stopped. Bound control credential lifetime and distribute
revocation/trust generations; do not claim remote shutdown without connectivity.

## Database and controller changes

Proposed small schema additions:

- Installation singleton: public metadata, wrapped root key and version.
- DeploymentCredential: purpose/owner, public cert chain, encrypted private key,
  fingerprint, validity and active/pending/retired generation. Fixed purpose
  enumeration; avoid a generic user-editable executable configuration store.
- Daemon: UUID, approved address, expected identity, token verifier, lifecycle,
  pending/active boot and trust generation. Record bounded current/pending boot
  credentials; do not retain unlimited private credentials on every restart.
- ControllerState becomes per-daemon, with separate sequence/boot/observations.
- Instance gets daemon assignment; existing installation migrates to one default
  daemon. Snapshot identity limits and reservations remain per-daemon, with future
  global subnet-allocation policy explicitly distinct from host reservations.

Controller loads DB-owned credentials through the runtime store, verifies unique
daemon identity as well as approved hostname, and sends only assigned instances
and tombstones. A failed daemon must not block synchronization to healthy daemons.
Keep one supervised controller process and bounded per-daemon work; no queue.

Initial milestone supports multiple registered daemons with explicit assignment,
but no automatic failover or live instance moves. Reject moves while active; later
migration needs stop acknowledgment/fencing and node-specific tombstones before
the new daemon can start. Simply changing a foreign key could leave two VPNs active.

Preserve existing boot/sequence/revocation fences. Enrolling does not reset durable
desired history, revive deleted IDs or override a stale-DB failure.

## Rotation, outage and migration

Control leaf certificates renew before expiry through authenticated enrollment
or the existing mTLS connection; use current/pending generations and a bounded
overlap, test the replacement before retiring the previous pair. Reload/replace
TLS listener/client contexts explicitly. Define control CA rotation as staged
dual trust followed by confirmed rollout and old-trust removal. Browser certificate
replacement uses atomic runtime files and graceful Apache reload. Automatically
renew generated browser leaves without changing their public root CA; imported
external certificate renewal remains an operator workflow initially.

Keep the current policy that valid VPNs can continue through controller outage
until instance trust expires; expose expired/unrenewable control state. A restarted
daemon cannot enroll/start VPNs while the webapp/DB is unavailable. Restoring DB
plus external unlock secret restores decryptability, not rollback safety: existing
revocation/tombstone recovery rules continue to apply.

For existing deployments, an explicit import command must validate/decrypt the
existing data_key and import browser/controller/daemon credentials atomically.
Preserve the exact old data root to retain bundle encryption, Django signatures
and controller identity. Import missing control-CA signing key separately, or
schedule explicit replacement and daemon reenrollment; a public control-ca.crt
cannot issue certificates. Never silently replace authorities on upgrade.
Validate restart/decryption/control connectivity before retiring old source files;
do not automatically delete operator secrets. Default fresh installs use the new
flow only after migration is available. Update Compose, operator docs and tests
together; keep current file provisioning working until that transition is tested.

The proposed final Compose removes the six webapp certificate/data mounts and
three daemon certificate mounts. It retains an external webapp unlock input and
scoped daemon enrollment inputs; optional MySQL secrets remain. Runtime secrets
are materialized only on tmpfs, container restrictions stay in place.

## Milestones and acceptance

| Stage | Changes | Completion evidence |
| --- | --- | --- |
| B1: credential store and startup | Installation/wrapped key schema, bootstrap settings, first-run issuer, tmpfs export | SQLite/MySQL fresh start, repeat/concurrent initialization, interrupted transaction, wrong/missing unlock input, encrypted DB contents, no persistent PEM files |
| B2: safe upgrade | Explicit legacy import, stable root/identities, missing-signing-key handling, Compose transition | Existing encrypted bundles/profiles survive upgrade and restart; failure preserves old state; operator files remain untouched |
| B3: enrollment | Daemon registry/token UI, verified HTTPS endpoint, pending boot, tmpfs control identity | Correct enrollment; reject wrong/revoked/cross-daemon token, wrong HTTPS trust, unapproved address/identity, stale response, simultaneous live boot; idempotent response retries |
| B4: connected pipeline | Per-daemon controller/assignment, unique mTLS identity, snapshot resync and UI observations | Two daemon containers, distinct assignments; no cross-delivery; one outage leaves other working; empty reboot reenrolls and recovers real OpenVPN; revocation/tombstone fences preserved |
| B5: lifecycle and operations | Leaf renewal, staged trust/CA changes, Apache reload, token/unlock rotation, recovery docs | Expiry/outage/rotation/rejection tests; root rewrap preserves DB data/identities; no leaked secrets in logs; full restricted pipeline passes in both DB modes |

Implementation locations: new webapp control/credential_store.py, bootstrap.py
and enrollment.py plus models/migrations/forms/views/templates; refactor settings,
CLI startup and controller; add daemon enrollment.py and TLS-context renewal;
update both Docker entrypoints and dockers/compose*.yaml. Extend component tests
and dockers/tests/pipeline_* with real enrollment/rotation/multi-daemon scenarios.
No additional runtime dependency is planned; confirm APIs against the installed
Ubuntu cryptography/Python versions rather than requiring host/package upgrades.
