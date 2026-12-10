# CA inventory and issuance policies

Credential lifecycle segments 1.1–1.4 are implemented. An administrator can open
**CA Management** in the main menu (`/administration/cas/`) and choose **Configure**
for the browser CA, control CA or an instance CA. Other management roles cannot
read or change these pages. Policy changes require CSRF protection and are audited.

The overview and detail pages show signed validity, current configuration, generation
history, affected instances/consumers, pending jobs, deadlines, redacted errors,
retries and acknowledgements. Confirmed runtime generations and observation times
are separate from DB intent; missing confirmation remains unknown. External sources
are identified separately. Automatic renewal stages replacements and the controller
delivers trust, certificates and CRLs through verified rollout phases. External
HTTPS upload/path configuration remains a later lifecycle segment in
[the implementation register](TO_IMPLEMENT.md#1-credential-lifecycle-and-deployment-cleanup).

## Database state and existing identities

Migration `0008_credential_lifecycle` adds versioned authority, policy, credential,
generation, job and rollout participant records. Issuer relationships, desired and
confirmed active references, retry/deadline fields and acknowledgements have durable
storage. Unverified active references
remain empty rather than claiming delivery succeeded.

Migration `0009_ca_management_actions` adds authority quarantine, revocation reasons,
job base/dependency references, emergency mode and attempt/completion timestamps.

Migration `0010_automatic_renewal` adds a durable per-credential renewal cursor and
short-lived device proof challenges. Bootstrap fills cursors from authenticated
inventory, including existing installations; schema migration needs no secret.

Migrations `0011` through `0013` add persisted trust/switch/retire phases, independent
per-daemon credential revisions and encrypted pending requests, approved management
origin transitions and confirmed runtime observation timestamps.

After authenticated vault unlock, bootstrap imports existing signed objects without
issuing replacement CAs or changing installation, daemon or instance identities.
Backfill is transactional and idempotent and includes existing revoked devices.
Schema migration itself needs no unlock secret and does not decrypt the vault.
New instance revisions, device issuance/revocation and daemon enrollment update the
inventory in their existing transactions. Historical generations remain protected.

Existing `Installation`, `Instance`, `Daemon` and device records continue to supply
the operational credentials. Verified staged activation updates these DB-owned
identities and their inventory references together. CA keys are encrypted under the same vault root
with the application credential encryption domain. Device private keys are still
not retained. Public-only inventory pages never decrypt private keys.

Runtime credentials remain derived files: webapp credentials on tmpfs, daemon
pairing and accepted snapshots in its private writable container layer. No
credential-file ENV options are restored, and bootstrap ownership rules are unchanged.

## Policy configuration

Policy saves create a new revision. Concurrent stale edits are rejected, and an
existing generation retains its original policy reference and signed validity.

| Setting | Default | Supported range |
| --- | --- | --- |
| CA validity | 3650 days | 30–36500 days |
| Browser/controller/daemon leaf validity | 90 days | 1–3650 days |
| VPN server/device leaf validity | 365 days each | 1–3650 days |
| CRL validity | 7 days | 1–365 days |
| Rollout and overlap windows | 3600 seconds each | 60–604800 seconds each |

Leaf and CRL validity plus rollout/overlap/clock margin must fit within configured
CA validity. Rollout plus overlap,
ten minutes of clock margin and a scheduler tick must fit within the last quarter
of the shortest applicable CA/leaf/CRL lifetime. Irrelevant leaf settings are hidden
and preserved for each CA scope. These are configuration bounds; actual issuance
remains capped by the signing CA's signed expiry.

Optional subject metadata supports organization, organizational unit, country,
state and locality. Identity common names, TLS purposes and authority constraints
remain fixed by the application. Browser approved SANs support canonical DNS names
and IP addresses. Existing browser/enrollment names cannot be removed until staged
replacement is implemented. Control and VPN names remain bound to registered identities.

Saved device validity/subject settings apply to subsequent device profile issuance;
CRL settings apply to subsequent CRL rebuilds and deployment leaf settings to new
daemon enrollment. The shared manual/automatic staging signer consumes replacement
policies; saving a policy does not alter existing signed certificates or their due dates.

Metadata comes from signed certificate/CRL contents, including validity intervals,
issuers, serials, fingerprints, SANs, key algorithm, CRL numbers and revoked serials.
The due time is the signed end minus one quarter of the signed lifetime. Remaining
time and percentage are computed when read. Automatic checks stage renewal when
the signed interval reaches that threshold; activation remains a separate step.

## Validation

The existing isolated `docker_tests/configuration_unit.py` harness includes
`control_tests.test_credential_inventory` alongside the management and field-delivery
suites, covering SQLite and MySQL. Nine additional tests cover migration preservation,
idempotent encrypted backfill, signed metadata/deadlines, policy validation/history,
new device/CRL/daemon issuance, permissions/CSRF, hidden fields and durable retry/ACK
records. The earlier daemon migration test now restores the latest schema afterward.

`control_tests.test_ca_management` adds 19 tests for manual staging, same-key renewal
versus key rotation, CA/dependent signatures, revocation reasons and existing stop
paths, compromise quarantine, monotonic CRLs, stale requests, retry/cancellation,
authorization/CSRF, public downloads, status projection and exception redaction.

`control_tests.test_credential_scheduler` and `control_tests.test_device_renewal` add 25 tests:
all nine inventory classes immediately before/at/after the threshold, custom signed
lifetimes, issuer ordering, partial staging rollback, bounded batches/backoff,
external material, clock changes, real EC/CSR proofs, replay rejection, client
installation reports and request/rate bounds. The full harness passes 114 tests
with each database as of 2026-12-10.

`webapp_tests/credential_bootstrap_smoke.py` runs inside a disposable webapp container
with `/tmp` and `/run/ianitores` tmpfs. It verifies real bootstrap twice, stable
inventory, runtime file permissions and administrator inventory rendering. It does
not touch a preview database or start remote daemons.

The Apache `bootstrap_probe.py` also checks the running certificate worker with
daemon delivery disabled, identity-preserving restart, private runtime files,
wrong/missing unlock input, concurrent bootstrap and clean shutdown.

`control_tests.test_credential_delivery` adds rollout, live-fingerprint fencing, lost ACK,
boot change, CRL/CA transitions, expiry/recovery, atomic file failure, reload failure,
host/origin validation and observed-stop checks. The disposable
`multi_daemon_smoke.py` harness with `IANITORES_TEST_CREDENTIAL_DELIVERY=1` exercises
real Apache reload, two enrolled daemons, control/browser/VPN CA changes, device
HTTPS handoff, renewed OpenVPN client acceptance, old-client rejection and restart.

## Manual actions and delivery boundaries

Choose **Status and management** beside a CA to inspect its credentials and jobs.
Each action has a confirmation page listing affected consumers and trust/profile
changes. Requests are restricted to existing authorized identities; revoked devices,
retired instances and revoked daemon registrations cannot be refreshed. No arbitrary
subject signing or CA private-key download is exposed.

- **Refresh certificate / CA** signs a new serial using the existing public key
  and retained private key where available. Devices receive a certificate-only
  staged replacement; their private keys are never retained.
- **Rotate key / replace CA** generates a new key. CA renewal/replacement also
  stages eligible dependent certificates and CRLs against the new issuer. Device
  key rotation uses the authenticated CSR/client handoff below; management never
  generates or retains a replacement device private key.
- **Refresh CRL** stages a signed CRL, preserving known revoked serials and advancing
  the number even after cancelled staging. This also supports a first control CRL;
  control connections enforce and reload full signed CRLs.
- **Revoke certificate** records an irreversible reason and timestamp. Device
  revocation uses the existing CRL/bundle path; daemon revocation uses its terminal
  owner-revocation path; VPN server revocation requests stop and prevents restart
  or new profile issuance. A revoked controller identity is blocked from normal
  outbound delivery. These local decisions do not prove remote disconnection.
- **Retire CA** blocks new issuance and records trust-removal work without deleting
  keys or history. **Declare CA compromised** additionally stages a new CA key and
  eligible descendants with no normal old-trust overlap. Both decisions are
  irreversible through cancellation; recovery requires explicit trust replacement.

Routine requests initially stage material without claiming installation. The controller
then distributes public trust, switches leaves after required trust acknowledgements,
verifies actual consumers and retires old trust. Jobs and participants identify
required acknowledgements. **Request delivery / retry** persists retry intent and
reuses the same signed generation. **Cancel unactivated operation**
cancels a routine job and its dependent work only before any activation/acknowledgement.
Committed security decisions cannot be cancelled. Security actions supersede routine
pending work while retaining signed history.

CA quarantine prevents new managed issuance; instance quarantine prevents starts
and new profiles, and control CA quarantine blocks ordinary controller connections
and new enrollment issuance. Browser CA retirement gates management requests with
503; operator browser trust stores must also be updated externally. Unconfirmed remote
trust removal remains visible. Unreachable daemons can continue locally valid VPNs;
compromised or retired trust may require external fencing until replacement trust
has been installed. No bootstrap
fallback, verification bypass or confirmed remote stop is inferred from a DB update.

## Runtime activation and outage recovery

Each operation persists a bounded **trust → switch → retire** journal. Public
trust reaches managed consumers first; new leaves must then be observed at the
actual TLS endpoint or in an applied VPN revision before old trust is removed.
Browser CA changes wait for an operator's explicit fingerprint acknowledgement;
VPN CA changes wait for existing devices' authenticated installation reports.
These reports cannot prove installation in every unmanaged browser or VPN client.
Offline participants remain unconfirmed, with independent retries per daemon.

Same-key CA refresh still distributes a new certificate pin. It uses one
indistinguishable subject/key trust entry, preferring the replacement. CA rekeying
adds a unique subject serial number while retaining the configured common name:
OpenVPN rejects bundles containing different CA keys with identical subjects.

The webapp publishes a complete private tmpfs generation using an atomic `current`
symlink, gracefully reloads Apache, then verifies its actual served certificate,
hostname and chain. Old derived files are pruned after completion. Controller and
daemon TLS contexts reload explicitly. VPN server/CA/CRL delivery increments the
instance revision and restarts the affected OpenVPN process; connected clients may
disconnect and must reconnect with valid profiles. Full control and instance CRLs
retain revoked serials and monotonic numbers. Renewal cannot clear revocation.

Credential delivery requires the existing owner's mTLS identity and unique peer
token. Daemons atomically save the generation in their writable layer before
acknowledging it. Credential revisions/digests, boot IDs and snapshot histories
remain independently fenced. The webapp verifies the actual TLS socket fingerprint,
not just a daemon's status claim. No network request holds a database lock.

To move a daemon's management origin, first configure the replacement browser
SAN, stage a browser CA operation, and use **Stage origin** during its trust phase.
The new origin must serve the approved replacement browser key over verified HTTPS.
The daemon probes it before saving the URL. Only after all affected saved origins
have moved may the old SAN be removed. Configure DNS/container aliases beforehand.

Overlap is bounded by the recorded deadline, including during management outages.
Daemons independently reject retired control trust and stop VPNs whose approved
trust has expired. Unrelated locally valid VPNs continue. Deadline expiry never
extends old trust automatically. **Recover using replacement trust only** explicitly
resumes with new trust; expired staged material is replaced rather than activated.
Compromised-CA recovery immediately excludes compromised roots and can require new
device profiles and external fencing of unreachable consumers.

If the management interface itself is inaccessible, run
`ianitores-webapp recover-credentials --job JOB_UUID` inside the webapp container
with the existing database and `IANITORES_MAIN_SECRET`, then restart the webapp.
It authenticates the existing vault and stages replacement-only local credentials;
it never re-enrolls a provisioned daemon. Install the replacement browser CA in
operator browsers as required. An expired/revoked peer leaf, expired daemon-side
control CRL, or already removed owner trust can prevent remote mTLS recovery.
Use the existing explicit fencing/replacement procedure in those cases; INIT_TOKEN
and TLS-verification bypasses cannot repair established identities.

Browser CA retirement disables management requests; removal from unmanaged browser
trust stores requires operator action and remains unconfirmed. Instance CA retirement
requires an observed stop. Control CA retirement requires durable receipt followed
by withdrawal of authenticated control access. Retained security history is never
deleted by retirement.

## Automatic renewal and external sources

At startup and through the existing controller, the scheduler reads each signed
certificate/CRL and stages renewal at 25% remaining actual lifetime. Each identity
has a DB cursor with due/check times, attempts, last result and related job. The
controller checks for work every two seconds in one separate bounded worker;
a batch checks at most 32 identities and normally revisits each after 60 seconds.
Oldest check times go first so a backlog is processed fairly. The worker runs even
when daemon synchronization is disabled; that flag still disables daemon network I/O.

Issuers renew before dependents when due or when the configured full replacement
lifetime would no longer fit. The signer is shared with manual actions. Pending
signed replacements survive restart and are reused, including failed delivery.
Staging failures retry from 60 seconds up to one hour without leaving partial
generations. Delivery-failure bookkeeping uses the same bounded backoff and retains
the signed target. No new signing key is
generated merely because a peer is unavailable.

An operator-cancelled automatic event stays cancelled for that configured base;
the UI reports that manual refresh or a new configured generation is required.
Unactivated automatic leaf work can be superseded by required issuer renewal, but
manual work or acknowledged client delivery is not silently cancelled. A staged
replacement that expires before activation is reported for operator recovery rather
than triggering an endless issuance loop. Startup can prepare a valid staged local
browser/controller replacement before listener startup; expired credentials never
authorize network delivery. Expired issuer rollouts require explicit recovery.

External certificates are monitored at the same threshold. Without a supplied
replacement, status is `external-due`; an already staged supplied replacement is
shown as awaiting delivery. The scheduler does not use or assume an external CA's
private key. Upload and mounted-path import/detection remain segment 1.5, and ACME
or other external issuance automation is outside this scope.

The device handoff API returns public certificate/chain updates for an existing
profile. Clients replace its `<cert>` and applicable `<ca>` blocks, keeping their
private key locally; a CSR key change also requires replacing `<key>` locally.
Installation reports are separate from daemon trust activation. The app does not
install updates on unmanaged clients. See the [device renewal protocol](api/device-renewal.md).
