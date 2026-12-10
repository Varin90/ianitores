# Database-owned credentials and daemon enrollment

Implementation recorded 2026-12-08. Vault/first-start HTTPS, removal of
external browser/daemon certificate/key path ENV options, multi-daemon registry
and real INIT_TOKEN enrollment are implemented. The daemon saves its pairing and
disables bootstrap reuse after provisioning; normal APIs require unique token and
mTLS. Preview uses that flow with its existing MySQL data. No legacy installs need
migration. Durable VPN snapshots/offline restart are implemented and tested with
real traffic.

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

IANITORES_MAIN_SECRET is webapp-only and required on every restart. Storing both
encrypted keys and their only decryption secret in the same DB would not protect
a stolen DB backup. Daemons must never receive this secret. IANITORES_INIT_TOKEN
is a separate authentication input, never a database encryption key. Optional
MySQL connection credentials remain deployment inputs because DB access precedes
reading its credential store. The DB remains the management authority; the daemon
retains its issued identity and accepted state locally for independent recovery.

## Runtime credential paths

External browser/daemon TLS certificate/key path options and corresponding mounts
are removed. Apache, OpenVPN and Python TLS consume internally managed files at
fixed paths. Webapp runtime credentials use tmpfs; daemon credentials persist in
its writable container layer. No legacy credential-file import is provided.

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

## Enrollment configuration

| Component | Variable | Purpose |
| --- | --- | --- |
| Webapp | IANITORES_MAIN_SECRET | Required external high-entropy database unlock/encryption input |
| Webapp and daemon | IANITORES_INIT_TOKEN | Shared high-entropy ENV bootstrap token; usable only for unprovisioned daemon enrollment |
| Webapp | IANITORES_PUBLIC_URL | Browser hostname/SAN configuration, retained |
| Daemon | IANITORES_WEBAPP_URL | Verified enrollment HTTPS origin reachable from daemon |
| Daemon | IANITORES_DAEMON_ID | Stable UUID allocated in Administration |
| Daemon | IANITORES_WEBAPP_CA_B64 | Public CA certificate for self-managed webapp HTTPS; unnecessary with system-trusted HTTPS |

Documentation examples use placeholders, never working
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

1. Validate unlock input and DB configuration using separate bootstrap settings
   that have no runtime data-key dependency and expose no HTTP.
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
generation does not automatically establish browser trust.
An internal enrollment hostname must be included in the generated certificate's
SANs; localhost alone is insufficient when the daemon calls https://webapp:8443.
Hostname changes require explicit certificate replacement, preserving old trust
until rollout is complete.

## Connecting a daemon

Administration registers the configured daemon origin and supplies its stable UUID
and public HTTPS trust. The current registry has one row. Launch configuration
includes shared INIT_TOKEN, webapp HTTPS trust and the registered ID. The ID is
public identification. Management's configured origin controls its API destination.

Use INIT_TOKEN only while the daemon is unprovisioned, for the bootstrap endpoint,
with constant-time checking, bounded requests and throttling. A matching value
proves membership in the group
of token holders; every daemon knows it, so it cannot independently prove which
daemon is requesting or authenticate the webapp's role. Verify webapp HTTPS
before submission. Management uses its configured origin for delivery. Enrollment must not become an
automatic grant of access to an arbitrary existing daemon registration.

On accepted enrollment the webapp generates a cryptographically random unique
peer token for that daemon/owner pairing, distinct from its UUID and from INIT_TOKEN.
It stores the token encrypted in DB and pushes it with the daemon's control
credentials. The daemon atomically saves its provisioned identity/token, owner
identity and approved management origin/trust in its private
container writable layer (directory0700/files0600). Both sides use the issued token
for established peer requests, bound to the daemon/owner identity;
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
and recreating a container removes the pairing. Its confirmed management registration
continues rejecting INIT_TOKEN. Revoked registrations remain revoked.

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
    W->>D: Push DB-owned snapshot using unique peer token and mTLS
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

Issue a server certificate for the approved endpoint names and bind its encrypted
identity record to the registered daemon UUID. Deliver only that daemon's pair, public
control trust and expected controller identity. Generate none of the keys from
tokens. The daemon retains its issued pair in its private writable layer and proves
possession through mTLS; it never receives MAIN_SECRET or CA signing keys.
Snapshot delivery remains webapp-to-daemon; the webapp must be able to reach the
registered API origin, even when enrollment worked through outbound NAT.

A provisioned restart generates a fresh boot/session while retaining owner and peer
credentials. Confirmation updates the registered boot. Initial issuance retries
remain bound to the same enrollment attempt. The model's revoked flag is checked
by enrollment and delivery. A confirmed registration cannot be replaced using the
shared token. The daemon uses its saved management origin after provisioning.

After restart, a provisioned daemon restores its own committed state and starts
eligible VPNs without waiting for the webapp. Reconnect asynchronously with saved
unique credentials and bounded backoff; never return to INIT_TOKEN. An unprovisioned
container requires the webapp for first enrollment and its initial snapshot.
Revoked enrollment is rejected. An unreachable daemon can continue locally valid
VPNs until trust expires because management cannot deliver new stop/revocation
intent without connectivity.

## Daemon persistence and offline restart

The private state directory is /var/lib/ianitores-daemon in the container writable
filesystem. Do not mount it as tmpfs, bind mount or Docker volume,
and do not declare a Dockerfile VOLUME for it. It survives stop/start and restart
of that same container, but is lost on container removal/recreation, including
Compose recreation for image upgrades. This is deliberately not a cross-container
backup mechanism. See [Docker storage lifetimes](https://docs.docker.com/engine/storage/).

The daemon service has a writable container layer. The webapp root remains read-only
and its runtime secrets use tmpfs. Preserve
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
Startup and close remove only ephemeral process material.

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
The v2 API records durable acceptance across ordinary container restarts.

Offline operation remains bounded by the stored instance CA/server/CRL validity;
do not bypass expiry to keep VPNs running. Unavailable management cannot deliver
new configurations/revocations, renew trust or remotely guarantee stopping a VPN.
Expired control credentials prevent control connectivity but must not unnecessarily
block locally valid VPN recovery. They never authorize shared-token bootstrap;
saved owner binding remains authoritative during recovery.

## Database and controller state

The Installation singleton stores public metadata, wrapped root and encrypted
deployment credentials. The Daemon row stores approved origin, encrypted issued
identity/token, enrollment and boot state, per-daemon sequence/contact/error and
revocation generation. Instance assignment is fixed to a daemon. The controller
sends each daemon only its assigned bundles/tombstones and verifies approved-origin
TLS plus unique peer credentials. Boot confirmation checks current and previous
verified endpoints; [daemon management](daemon-management.md) describes the lifecycle.
It captures DB work under the mutation lock and sends outside the transaction.

The existing credential_store.rewrap primitive changes the wrapping secret while
preserving the root and encrypted identities. Shared bootstrap and unique peer
credentials occupy separate domains. Provisioned peers use unique credentials
across ordinary restarts regardless of changed bootstrap ENV.

## Recovery boundaries

The encrypted database plus external unlock secret restores decryptability. A
surviving daemon retains sequence/revocation fences across restarts. Removing or
rolling back local storage loses or regresses that history. Losing both histories
removes stale-restore protection. Follow the [explicit backup recovery
rules](api/daemon-v2.md#restart-and-backup-recovery) before reconnection.

There are no legacy installations to migrate. Fresh initialization and authenticated
restart preserve local data and authority identities. MAIN_SECRET is supplied only
to management and INIT_TOKEN to both containers. Unique tokens are webapp-issued.
Webapp runtime secrets use tmpfs and daemon state uses its private writable layer.
Neither component automatically deletes operator databases, credentials or resources.
