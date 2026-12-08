# Database-owned credentials and daemon enrollment

Status: implementation in progress, 2026-12-08. Vault/first-start HTTPS, removal of
external browser/daemon certificate/key path ENV options, single-daemon registry
and real INIT_TOKEN enrollment are implemented. The daemon saves its pairing and
disables bootstrap reuse after provisioning; normal APIs require unique token and
mTLS. Preview uses that flow with its existing MySQL data. No legacy installs need
migration. Durable VPN snapshots/offline restart, multi-daemon routing and lifecycle
rotation/recovery remain unfinished; pairing persistence is separate from those.

## Requested outcome and recommended decisions

The webapp initializes its own credentials on first startup and stores durable
credential material in SQLite/MySQL. Newly connected daemons obtain their control
credentials from the webapp. Certificates/private keys no longer need separate
host files. Keep Python, Apache, Ubuntu26.04, plain HTML/CSS and the two-component
deployment; add no broker, certificate service or worker container.

User clarification, 2026-12-08: use IANITORES_MAIN_SECRET for database encryption
and IANITORES_INIT_TOKEN as a shared ENV bootstrap secret on webapp and daemons.
After initial authentication, the webapp issues a unique per-daemon peer token
and identity, stored in the webapp DB and pushed to the daemon's local files.
The user clarified that daemon files belong in the container's writable filesystem:
identity and the last accepted management state survive ordinary restarts, so
previously provisioned VPNs can recover without the management app. Removing the
container removes this local state; a newly created container enrolls again.
This replaces the earlier proposal for externally provisioned per-daemon tokens.
The user subsequently authorized implementation of this plan and the project plan.
Detailed protocol and rotation rules below remain proposals where not explicitly
selected by the user; resolve routine implementation choices within that scope.

IANITORES_MAIN_SECRET is webapp-only and required on every restart. Storing both
encrypted keys and their only decryption secret in the same DB would not protect
a stolen DB backup. Daemons must never receive this secret. IANITORES_INIT_TOKEN
is a separate authentication input, never a database encryption key. Optional
MySQL connection credentials remain deployment inputs because DB access precedes
reading its credential store. The DB remains the management authority; the daemon
retains its issued identity and accepted state locally for independent recovery.

## Removal of external TLS file options

The final runtime configuration must remove these operator-facing ENV options
from both application containers wherever currently supported:

- removed external certificate-path option and removed external key-path option.
- IANITORES_CONTROL_CA_FILE, IANITORES_CONTROL_CERT_FILE and
  IANITORES_CONTROL_KEY_FILE.
- IANITORES_DATA_KEY_FILE, replaced by IANITORES_MAIN_SECRET and the DB key hierarchy.

Remove the corresponding deployment secret mounts from Compose. Apache,
OpenVPN and Python TLS may still consume internally managed files at fixed
paths; removing external file options does not remove TLS or its verification.
Webapp runtime credentials remain on tmpfs; daemon credentials persist in its
container writable layer as described below.
Browser certificate import remains an authenticated application/administrative
operation that stores credentials in the DB. No legacy credential-file import
or backward-compatible runtime alternatives are required.

## Storage and key hierarchy

| Material | Durable location | Runtime recipients |
| --- | --- | --- |
| IANITORES_MAIN_SECRET | Operator deployment ENV, outside DB | Webapp bootstrap only |
| IANITORES_INIT_TOKEN | Operator deployment ENV, outside DB | Webapp and daemons, bootstrap authentication only |
| Installation UUID, format version and random derivation salt | DB, public metadata | Webapp |
| Random 32-byte root data key, replacing data_key host file | DB, authenticated-encrypted under a wrapping key derived from MAIN_SECRET | Webapp runtime only |
| Browser HTTPS CA/certificate/key | DB; private keys encrypted under root | Apache runtime tmpfs; public CA may be distributed for trust |
| Control CA certificate/key | DB; signing key encrypted under root | Webapp issuer; only public CA sent to daemons |
| Controller client certificate/key | DB; private key encrypted under root | Webapp controller runtime tmpfs only |
| Each daemon's control server certificate/key | DB; private key encrypted under root; issued copy in daemon container writable layer | That daemon only |
| Webapp-issued unique peer token and owner binding | Encrypted token in DB; daemon copy in private container writable layer | Only that daemon and its owning webapp; retained across boots until authenticated rotation |
| Instance PKI/bundles, revisions and tombstones | DB authority plus daemon's last committed accepted snapshot in its container writable layer | Assigned daemon resumes accepted intent without management |
| Process observations, PIDs and sockets | Fresh runtime state, not reusable desired state | Recomputed after each daemon boot; sockets/locks may use tmpfs |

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
| Webapp | IANITORES_MAIN_SECRET | Required external high-entropy database unlock/encryption input |
| Webapp and daemon | IANITORES_INIT_TOKEN | Shared high-entropy ENV bootstrap token; usable only for unprovisioned daemon enrollment |
| Webapp | IANITORES_PUBLIC_URL | Browser hostname/SAN configuration, retained |
| Daemon | IANITORES_WEBAPP_URL | Verified enrollment HTTPS origin reachable from daemon |
| Daemon | IANITORES_DAEMON_ID | Stable UUID allocated in Administration |
| Daemon | IANITORES_WEBAPP_CA_B64 | Public CA certificate for self-managed webapp HTTPS; unnecessary with system-trusted HTTPS |

Example values in future documentation must be placeholders, never working
credentials. Read ENV inputs at process startup; avoid secret CLI arguments,
image ENV/ARG instructions, query strings, logs and UI redisplay. The webapp parent
can remove the unlock input from child environments after writing the required
root key to private tmpfs; operator access to container configuration still exposes
direct ENV injection. The user-selected bootstrap interface is ENV; do not retain
the previous INIT_SECRET or per-daemon ENROLLMENT_SECRET options. Docker documents
the exposure tradeoff and an alternative secret delivery mechanism in its
[Compose secrets guide](https://docs.docker.com/compose/how-tos/use-secrets/).

Neither secret is an administrator password. MAIN_SECRET unlocks DB content;
INIT_TOKEN admits an enrollment request. Management administrator bootstrap remains
explicit with no default account/password. Neither secret is generated into public logs.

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
Launch configuration includes shared INIT_TOKEN, webapp HTTPS trust and the
registered daemon ID. The ID is an identifier, not a secret or proof of ownership.

Use INIT_TOKEN only while the daemon is unprovisioned, for the bootstrap endpoint,
with constant-time checking, bounded requests and throttling. A matching value
proves membership in the group
of token holders; every daemon knows it, so it cannot independently prove which
daemon is requesting or authenticate the webapp's role. Verify webapp HTTPS
before submission and require the approved endpoint/boot checks below before
activating a daemon or delivering instance bundles. Enrollment must not become an
automatic grant of access to an arbitrary existing daemon registration.

On accepted enrollment the webapp generates a cryptographically random unique
peer token for that daemon/owner pairing, distinct from its UUID and from INIT_TOKEN.
It stores the token encrypted in DB and pushes it with the daemon's control
credentials. The daemon atomically saves its provisioned identity/token, owner
identity, approved management origin/trust and credential generation in its private
container writable layer (directory0700/files0600). Both sides use the issued token
for established peer requests, bound to the daemon/owner identity and token generation;
requests additionally carry the current boot/session fence. Retain mTLS. An ordinary
restart changes the boot ID, not the owner or peer token.
Do not accept INIT_TOKEN as a fallback on normal control APIs. A peer token does
not grant administrator access, another daemon's access or DB decryption.

First provisioning is an atomic local state transition: commit credentials and the
provisioned marker together, then stop accepting INIT_TOKEN for that daemon. Do
not implement a daemon endpoint that overwrites this pairing with the shared token.
The webapp must likewise reject shared-token requests for an already provisioned
registration; repeat calls during pending provisioning must be idempotent and bound
to the same pending identity. Confirm completion using the issued credentials.
If that confirmation is lost, the daemon retries with its saved unique token.

Provisioned daemons reconnect only to their saved owner using issued credentials.
Management outage, TLS expiry, changed ENV, a missing token file or corrupt saved
state must never reopen bootstrap or silently replace ownership. Credential/token
rotation requires authentication as the current owner. Incomplete/corrupt state
fails closed for enrollment; it is not equivalent to a fresh container. Reserve
bootstrap for a genuinely uninitialized state directory. Resetting ownership is an
explicit operator recovery/recreation action, not an automatic fallback. Removing
and recreating a container removes the pairing; the webapp must require explicit
replacement approval for its old registration rather than accept INIT_TOKEN as proof
that the new container owns it. Revoked registrations remain revoked.

```mermaid
sequenceDiagram
    participant O as Administrator
    participant W as Webapp and database
    participant D as New daemon
    O->>W: Register daemon and approved API origin
    W-->>O: Daemon ID, public HTTPS CA and launch configuration
    O->>D: Configure enrollment inputs
    D->>W: Verified HTTPS enrollment with shared INIT_TOKEN and fresh boot UUID
    W->>W: Validate registration; store pending unique token and server credentials
    W-->>D: Unique peer token, own server pair, public control CA, controller identity
    D->>D: Persist pairing; disable INIT_TOKEN; start private mTLS API
    W->>D: Verify daemon identity and boot over mTLS
    W->>D: Push assigned DB-owned snapshot using unique peer token and mTLS
    D->>D: Atomically persist accepted snapshot before acceptance response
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
tokens. The daemon retains its issued pair in its private writable layer and proves
possession through mTLS; it never receives MAIN_SECRET or CA signing keys.
Snapshot delivery remains webapp-to-daemon; the webapp must be able to reach the
registered API origin, even when enrollment worked through outbound NAT.

Track a fresh boot/session on each restart while retaining provisioned identity.
Mark a boot connected only after the controller verifies the saved peer credentials,
expected identity and new boot by mTLS. Registration/token issuance retries during
initial provisioning are idempotent. Reject simultaneous live boots and identity
replacement while the prior boot is reachable. Unreachability alone, including the
earlier proposed30s grace, must not authorize takeover using INIT_TOKEN. Normal
restart uses the existing unique credentials; replacement of a lost container
identity requires explicit administrator approval and checks of the approved origin.
Address/owner changes also require explicit action. This is not distributed fencing
of a partitioned old host; automatic cross-host failover remains unsupported. A daemon's claimed
origin must not override its administrator-approved destination. Validate destination
scheme/ports, forbid redirects, reject metadata/link-local targets and provide
deployment-configured allowed management networks; intended private Docker/LAN
addresses must remain usable. This is a new privileged outbound-request surface.

After restart, a provisioned daemon restores its own committed state and starts
eligible VPNs without waiting for the webapp. Reconnect asynchronously with saved
unique credentials and bounded backoff; never return to INIT_TOKEN. An unprovisioned
container requires the webapp for first enrollment and its initial snapshot.
Revoked enrollment is rejected. For a live revoked daemon,
controller immediately stops sending bundles, rejects its credentials and requests
stop if reachable; locally retained valid VPNs on an unreachable host cannot be
remotely guaranteed stopped. Bound control credential lifetime and distribute
revocation/trust generations; do not claim remote shutdown without connectivity.

## Daemon persistence and offline restart

Use a private state directory in the container writable filesystem, proposed
/var/lib/ianitores-daemon. Do not mount it as tmpfs, bind mount or Docker volume,
and do not declare a Dockerfile VOLUME for it. It survives stop/start and restart
of that same container, but is lost on container removal/recreation, including
Compose recreation for image upgrades. This is deliberately not a cross-container
backup mechanism. See [Docker storage lifetimes](https://docs.docker.com/engine/storage/).

Plan to remove read_only:true for the daemon service so it can write its container
layer. Keep the webapp root read-only and its runtime secrets on tmpfs. Preserve
the daemon's capability restrictions, no-new-privileges and private file permissions.
Ephemeral sockets, locks and scratch files may remain under /run/ianitores tmpfs.
Store daemon-issued private keys/tokens as private local files; the webapp's DB
encryption does not also encrypt these usable daemon copies. No secrets go in images.

Persist the complete last accepted snapshot: supplied configuration/PKI files,
network policy, desired running/stopped/deleted intent, revisions, restart IDs,
tombstones, controller/owner binding, sequence, canonical content digest and
revocation/trust history needed for regression checks. This is a validated replica
of management intent, not daemon-authored configuration or a separate editable
source of truth. Persist accepted desired state rather than a stale running PID.

Validate the entire update before committing a complete generation. Stage files,
flush/fsync files and directory metadata, then atomically publish the generation
and its metadata. Send an acceptance ACK only after the complete state is committed
locally. A crash/disk-full must leave either the prior committed snapshot or the
complete new snapshot, never a partial mix. Keep recovery bounded and do not roll
back a committed revocation/tombstone to an older generation if files are corrupt.
Stop OpenVPN/processes and clean ephemeral files on shutdown, but never erase
provisioned identity, committed snapshots or rejection history on normal shutdown.
Remove current startup/close deletion of the daemon's durable working state.

At startup, load/validate the provisioned record and committed snapshot, verify
file hashes/permissions, restricted configuration grammar, key/certificate/CRL
signatures and current validity, policy and current host-network reservations.
Recreate firewall/NAT/interfaces/sockets and reconcile the stored desired state.
Running intent starts eligible VPNs; stopped instances stay stopped and deleted
instances stay deleted. A valid provisioned identity with no snapshot runs no VPNs.
Invalid/incomplete state fails closed for affected work, reports recovery needed
and never reenables INIT_TOKEN. Do not trust stored PIDs or mark work applied before
the new processes have actually started. Recovery/readiness reporting must distinguish
local VPN recovery from management connectivity.

Generate a new boot ID to reject delayed old-session packets, while retaining the
durable controller/owner, accepted sequence/revisions, tombstones and trust history.
Canonical saved snapshot content must be comparable independently of the transport
boot ID. On reconnection, exact same-sequence/content retries remain idempotent;
reject lower sequences, changed retries, older revisions, removed tombstones and
regressing revocations even after restart. Recompute applied/observed status for
the new boot; old successful observations are not evidence of fresh application.
Update the current v2 API's boot-only ACK/durability contract accordingly.

Offline operation remains bounded by the stored instance CA/server/CRL validity;
do not bypass expiry to keep VPNs running. Unavailable management cannot deliver
new configurations/revocations, renew trust or remotely guarantee stopping a VPN.
Expired control credentials prevent control connectivity but must not unnecessarily
block locally valid VPN recovery. They never authorize shared-token bootstrap;
explicit authenticated renewal/recovery must retain the saved owner binding.

## Database and controller changes

Proposed small schema additions:

- Installation singleton: public metadata, wrapped root key and version.
- DeploymentCredential: purpose/owner, public cert chain, encrypted private key,
  fingerprint, validity and active/pending/retired generation. Fixed purpose
  enumeration; avoid a generic user-editable executable configuration store.
- Daemon: UUID, approved address, expected identity, encrypted peer token/generation,
  provisioning lifecycle, pending/active boot and trust generation. Token/identity
  generations are independent of boots; retain bounded current/pending credentials.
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

## Rotation, outage and deployment transition

Control leaf certificates renew before expiry through issued-identity authentication
or the existing mTLS connection; use current/pending generations and a bounded
overlap, test the replacement before retiring the previous pair. Reload/replace
TLS listener/client contexts explicitly. Define control CA rotation as staged
dual trust followed by confirmed rollout and old-trust removal. Browser certificate
replacement uses atomic runtime files and graceful Apache reload. Automatically
renew generated browser leaves without changing their public root CA; imported
external certificate renewal remains an operator workflow initially.

Rotate MAIN_SECRET by rewrapping the unchanged root key. Rotate INIT_TOKEN as a
separate coordinated deployment ENV change; enrolled peers keep using their
unique tokens across restarts, while unprovisioned containers use the updated
bootstrap token. Rotate peer
tokens per daemon with pending/current generations and confirmed delivery. A
shared INIT_TOKEN compromise affects bootstrap admission across the deployment;
a unique token compromise affects its daemon/owner pairing. Never derive one from another.

Keep the current policy that valid VPNs can continue through controller outage
until instance trust expires; a provisioned daemon can also restart them from its
saved state while webapp/DB are unavailable. Expose expired/unrenewable control state.
Restoring DB plus external unlock secret restores decryptability, not rollback safety.
A surviving daemon container retains sequence/revocation fences across restarts;
never fast-forward a stale DB to bypass them. Removing/recreating the container or
rolling back its local storage loses or regresses that history: explicit backup
recovery rules still apply. Do not claim rollback safety after losing both histories.

There are no legacy installations to migrate. Implement fresh initialization and
authenticated restart only; omit credential-file import commands, old-root import,
missing legacy signing-key handling and backward compatibility requirements.
Update Compose, operator docs and tests together for the new credential flow.
Current file provisioning is development scaffolding awaiting that replacement,
not an interface to preserve. This scope decision does not authorize deleting any
existing local databases, credentials or Docker resources automatically.

The proposed final Compose removes the six webapp certificate/data mounts and
three daemon certificate mounts, together with the external TLS/key file ENV
options listed above. It supplies MAIN_SECRET to webapp only and shared INIT_TOKEN
to webapp and daemon; optional MySQL secrets remain. Unique peer tokens are
webapp-issued, not configured through per-daemon token ENV variables. Runtime
webapp secrets remain on tmpfs; daemon credentials and accepted configuration persist
in its writable container layer. Update daemon Dockerfile/Compose paths and remove
its read-only-root setting; do not add a persistent daemon volume.

## Milestones and acceptance

| Stage | Changes | Completion evidence |
| --- | --- | --- |
| B1: credential store and startup | Installation/wrapped key schema, bootstrap settings, first-run issuer, webapp tmpfs export | SQLite/MySQL fresh start, repeat/concurrent initialization, interrupted transaction, wrong/missing unlock input, encrypted DB contents, no persistent webapp PEM files |
| B2: fresh deployment configuration | Compose transition and removal of external TLS/key file ENV options; no legacy migration | Fresh deployment uses generated DB credentials/internal paths without old file inputs/mounts; restart preserves vault identities; no automatic deletion of local operator data |
| B3: enrollment and persistent ownership | Daemon registry, shared INIT_TOKEN only before provisioning, verified HTTPS, atomically saved unique token/owner in writable layer | Correct enrollment and crash-safe/idempotent provisioning; reject INIT_TOKEN after provisioning even after restart/outage/expiry, wrong/revoked/cross-daemon credentials, owner change through ENV, wrong HTTPS trust and simultaneous live boot; corrupt identity never falls back to bootstrap |
| B4: persistent delivery and offline recovery | Per-daemon controller/assignment, durable atomic snapshots/ACKs, unique token and mTLS identity, offline startup and current observations | Two daemon containers receive distinct tokens/assignments; management outage plus daemon stop/start or crash/restart recovers real VPN traffic without webapp; same token/owner retained; stopped/deleted/revoked intent and monotonic fences survive; partial write/disk-full never ACKs partial state; delayed old-boot requests rejected |
| B5: lifecycle and operations | Leaf renewal, staged trust/CA changes, Apache reload, MAIN_SECRET/INIT_TOKEN/peer-token rotation, container replacement/upgrade and recovery docs | Expiry/outage/rotation/rejection tests; root rewrap preserves identities; foreign management with INIT_TOKEN cannot take over a provisioned daemon; container recreation loses local state and requires explicit approved replacement/first provisioning; fresh unprovisioned container waits for management; expired VPN trust blocks traffic; full pipeline passes in both DB modes |

Implementation locations: new webapp control/credential_store.py, bootstrap.py
and enrollment.py plus models/migrations/forms/views/templates; refactor settings,
CLI startup and controller; add daemon enrollment.py, persistent state/atomic
snapshot recovery and TLS-context renewal; refactor daemon config.py, state.py,
supervisor.py, openvpn.py and __main__.py startup/shutdown cleanup. Update daemon
Dockerfile, both entrypoints and dockers/compose*.yaml. Revise architecture,
deployment/daemon guides and API v2 durability/restart contract together with the
implementation; those documents currently describe the implemented stateless model.
Extend component tests and dockers/tests/pipeline_* with real enrollment, takeover
rejection, offline restart, interrupted commit, rotation and multi-daemon scenarios.
No additional runtime dependency is planned; confirm APIs against the installed
Ubuntu cryptography/Python versions rather than requiring host/package upgrades.
