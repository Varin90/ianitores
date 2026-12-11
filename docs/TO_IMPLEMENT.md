# Open implementation tasks

This is the maintained register of unresolved implementation and acceptance work.
Deferred feature candidates require separate scope approval.

## 1. Credential lifecycle and deployment cleanup

Build an administrator-only **CA Management** menu for the browser HTTPS CA,
control CA and every instance CA, together with their issued certificates and
CRLs. Include internally issued browser, controller, daemon, VPN server and VPN
device certificates, plus externally supplied management-interface certificates.
The following phases replace the previous credential checklist. Segments 1.1 through 1.7
are implemented and accepted on SQLite and MySQL. See the
[final-image acceptance record](credential-acceptance.md). Manual and automatic renewal
stage signed generations, distribute bounded trust and verify runtime activation
before retiring old trust. See the [CA management guide](ca-management.md).
Keep the existing webapp/controller architecture and SQLite/MySQL
support; no additional certificate service or worker container.

### 1.1. Database model, inventory and policy

- [x] Add versioned DB records for authorities, certificate/CRL generations,
  issuer relationships, purpose/owner, source, lifecycle policies, desired and
  active generations, rollout participants, acknowledgements and lifecycle jobs.
  Store private keys and imported private material encrypted under the vault root.
  Persist settings, deadlines, progress, retries, failures and audit events so
  restarts resume the same operation. Runtime files are derived copies, never the
  authoritative configuration. Preserve existing identities during schema changes.
- [x] Add a **Configure** button for each CA. Support custom CA validity,
  purpose-specific leaf validity, CRL validity and bounded rollout/overlap timing;
  include editable subject metadata and approved SANs where applicable. Keep
  security-critical identity bindings, CA constraints and TLS purposes enforced.
  Start with existing validity defaults: ten-year CAs, 90-day deployment leaves,
  one-year VPN leaves and seven-day instance CRLs. Validate supported duration
  ranges and issuer/leaf/overlap compatibility. Policy changes affect subsequent
  issuance; they do not alter existing signed objects or their renewal deadlines.
- [x] Derive lifecycle metadata from the actual signed objects: issuer, subject,
  SANs, serial, public fingerprint, key algorithm, valid-from/to, actual lifetime,
  remaining time/percentage, renewal-due time and CRL update dates/numbers. Record
  source and effective policy separately, including externally controlled values.

### 1.2. CA Management status and operator actions

- [x] Add overview and detail pages with CA-to-certificate relationships, affected
  instances/daemons/devices, active/pending/retiring generations, next scheduled
  action, last attempt/success, sanitized errors and rollout acknowledgements.
  Distinguish healthy, due, staged, awaiting delivery/trust, failed, unreachable,
  expired, revoked and externally managed states. Show DB intent separately from
  the last confirmed runtime generation and observation time; unknown is not applied.
- [x] Provide public certificate/chain/CRL downloads, issuance/reissuance for
  existing authorized identities, certificate revocation with reason, CRL rebuild,
  CA replacement/retirement and trust rollout controls. Do not expose a generic
  arbitrary-identity signing endpoint or CA private-key download. Retain revoked
  serials, retired generations and security history; retirement is not deletion.
- [x] Provide an explicit compromised-CA/key response with affected-consumer
  inventory, replacement issuance and emergency trust removal. Distinguish it from
  routine renewal: compromised trust must not receive the normal overlap allowance.
  Show unreachable consumers and the limits of remote revocation during outages.
- [x] Add **Refresh certificate**, **Refresh CA**, **Refresh CRL** and explicit
  **Rotate key** actions as appropriate, including refresh before the due date.
  Show affected consumers, trust/profile changes and expected disruption before
  confirmation. Distinguish renewal/reissue from key rotation and apply both
  through the same staged lifecycle engine used by automatic jobs. Support safe
  retry and cancellation before activation; never undo committed revocations.
- [x] Require administrator authorization, CSRF-protected mutations and audit
  events for policy/import/renewal/rotation/revocation actions. Display only public
  credential metadata and redacted errors; no private keys, tokens or unlock
  secrets in pages, audit records or logs. Validate authorization on every action.

### 1.3. Automatic renewal at 25% remaining lifetime

- [x] Schedule renewal of every internally managed CA and certificate when
  `now >= not_after - 0.25 * (not_after - not_before)`, using UTC and the actual
  signed validity interval. This is the required automatic trigger, not a fixed
  number of days. Apply equivalent scheduling to CRLs using last/next-update.
  Run bounded periodic checks through the existing controller and check on startup;
  persist due work and use locking/idempotency to prevent duplicate generations.
  Retry failed delivery with bounded backoff without repeatedly issuing new keys.
- [x] Renew issuers before dependent leaves where needed. Never issue beyond
  issuer validity or create a renewal loop by repeatedly clipping leaf lifetimes
  against an expiring issuer. Validate new policies against the scheduler interval,
  clock skew and rollout window. Manual refresh uses the same validation, generation
  tracking and delivery checks without waiting for the threshold.
- [x] Cover browser, controller, daemon and VPN server certificates, all internal
  CAs and VPN device certificates. Device private keys are currently not retained:
  define certificate-only renewal using the existing public key and an authenticated
  CSR/proof-of-possession flow when a new device key is needed. Provide an
  authenticated certificate/profile update handoff and track pending installation.
  Never invent access to a device private key or claim automatic installation on
  unmanaged VPN clients. CA changes must also distribute updated client trust;
  expose required client actions and unconfirmed delivery explicitly.
- [x] Monitor external management certificates at the same threshold. Uploaded
  certificates require an operator-supplied replacement; a configured path can
  supply a replacement automatically as described below. Clearly report renewal
  due/blocked if no replacement exists. Do not claim to renew an external issuer
  without its signing capability; ACME/external issuer automation is separate scope.

### 1.4. Staged trust, certificate and CRL delivery

- [x] Implement bounded current/pending/retiring credential and trust generations
  for browser, control and instance PKI. Distribute new public trust before
  switching leaves, verify the replacement through the actual endpoint/consumer,
  persist acknowledgements, then retire old trust within the policy deadline.
  Handle same-key CA reissuance and explicit CA key rotation separately; neither
  implies that an existing certificate pin automatically accepts the new CA.
- [x] Cover browser trust used by daemon enrollment/reconfirmation as well as
  operator browsers, control trust on both webapp and daemon, and VPN trust in
  daemon bundles and device profiles. Stage browser SAN/origin changes and source
  switches explicitly. Account for offline/unmanaged consumers: show blocked rollout
  or required trust installation, retain only bounded valid overlap, and require
  explicit recovery if the deadline passes. Never silently broaden trust or use
  INIT_TOKEN to repair an established identity.
- [x] Authenticate credential delivery as the saved owner using current unique
  peer credentials and mTLS. Commit daemon generations durably in its writable
  layer before acknowledgement; retain boot/sequence/owner fences across retries
  and restarts. Do network I/O outside DB locks. Unavailable nodes must not block
  unrelated daemon renewal/delivery or locally valid offline VPN recovery.
- [x] Materialize validated browser files atomically on tmpfs, gracefully reload
  Apache and verify the served chain/hostname before marking activation successful.
  Reload controller client TLS contexts and daemon listener/trust contexts
  explicitly. Deliver renewed VPN server PKI/CRLs through revisioned bundles and
  verify daemon application, documenting necessary VPN restarts and disconnections.
- [x] Implement control-certificate revocation checking and control-CRL reload;
  preserve monotonic CRL numbers and all revoked serials per issuer for instance
  and control PKI. Renewal must never re-enable a revoked identity or revoked daemon.
  Report expiry/unrenewable state clearly and enforce validity. A failed activation
  may retain the prior still-valid credential only if no committed security change
  forbids it; expiry never grants an insecure rollback or verification bypass.

### 1.5. External management-interface certificate sources

- [x] Provide a management HTTPS certificate source selector: internally managed,
  **Upload bundle**, or **Configured path**. Support a PEM leaf/full chain with its
  matching private key, accepting a combined bundle or separate key input; document
  formats and chain ordering. Configure an explicit source path through the UI,
  optionally a separate key path, under an approved read-only container mount.
  Store the selected mode, paths and import metadata in the DB. This is an explicit
  new UI-managed source, not a return of removed TLS certificate/key ENV options.
- [x] Validate bounded input size, PEM contents, key match, chain/signatures,
  supported algorithms, TLS server purpose, validity and required public/internal
  hostname SANs before staging. Restrict path reads to approved mounted certificate
  locations; reject arbitrary filesystem paths and symlink escapes. Never execute
  uploaded content, fetch remote URLs or log key material. External issuer private
  keys are not required or imported.
- [x] Save the validated certificate/chain and encrypted private key in the DB
  for both source modes, including the last known good active generation. Runtime
  Apache reads only the managed tmpfs export. In path mode periodically detect
  replacement content and provide **Reload from path**; validate and stage imports
  through the same activation workflow. Handle partial file replacement by retrying
  without overwriting the valid DB generation. In upload mode provide replacement
  upload. Compare fingerprints to avoid duplicate imports/reloads.
- [x] Preserve the last valid DB copy across restart, unavailable mounts and
  invalid replacements while reporting source/active divergence. When validity
  expires, fail closed and expose an explicit recovery procedure; never silently
  switch back to an internal issuer. Switching HTTPS source must preserve daemon
  management trust continuity and must not replace the separate control CA.
  External lifetimes are displayed as supplied; internal validity settings cannot
  extend an externally signed certificate.

### 1.6. Tokens, vault operations and deployment cleanup

- [x] Add per-daemon peer-token rotation with current/pending generations,
  authenticated owner delivery, confirmed activation and bounded old-token overlap.
  Expose status and manual rotation alongside the CA Management lifecycle views.
  Certificate-based 25% scheduling does not define a token lifetime.
- [x] Provide an operational MAIN_SECRET rotation workflow around the existing
  tested root-key rewrap primitive, preserving the root, application identities
  and encrypted payloads. Stage/verify the externally retained replacement unlock
  input with restart/recovery instructions; the DB cannot be its sole repository.
  Treat root-data-key rotation as a separate operation with explicit scope/procedure.
- [x] Document and validate coordinated INIT_TOKEN deployment rotation. Fresh
  peers use the new shared ENV input; provisioned peers keep unique credentials
  across restarts and must never fall back to that input. Persist operation status
  in the DB without duplicating external unlock/bootstrap secrets there.
- [x] Remove residual `IANITORES_DATA_KEY_FILE`, `IANITORES_CONTROL_CA_FILE`,
  `IANITORES_CONTROL_CERT_FILE`, `IANITORES_CONTROL_KEY_FILE` branches and
  `init-secrets` scaffolding; keep removed `IANITORES_TLS_CERT_FILE` and
  `IANITORES_TLS_KEY_FILE` absent. Update tests, Compose and operator instructions,
  retaining MAIN_SECRET vault startup and internally managed runtime paths.

### 1.7. Validation and operator handoff

- [x] Add SQLite/MySQL tests for DB persistence, encrypted storage, policy bounds,
  inventory accuracy, roles/CSRF/audit, upload/path validation, restart resumption
  and schema changes preserving existing authorities/identities. Confirm APIs
  against existing Ubuntu-packaged dependencies before adding dependencies or
  requesting host upgrades.
- [x] Use a controlled clock to test immediately before, exactly at and after
  the 25% threshold for every CA/certificate class and CRLs, including custom
  lifetimes, issuer limits, overdue startup, clock skew and failed/retried work.
  Check automatic issuance separately from delivery/activation, including device
  certificate handoff and external replacement unavailable/present cases.
- [x] Run real Apache/controller/multi-daemon acceptance for manual and automatic
  renewal, CA/key/trust/token rotation, external upload and path replacement,
  graceful reload, expiry, outage, lost acknowledgements and interrupted rollout.
  Assert actual served/accepted generations and old-credential rejection after
  retirement. Cover CRL/revocation retention, offline VPN recovery, source switching,
  MAIN_SECRET rewrap/restart and ownership/bootstrap rejection in both DB modes.
- [x] Document menu actions, lifecycle states, defaults/custom durations, trust
  distribution and device-update responsibilities, external mounted-path setup,
  rotation/recovery procedures and expiry/outage limits. Record acceptance against
  the final images; do not describe scheduled/imported material as active without
  runtime verification.

Shared INIT_TOKEN is usable only before provisioning. Outage, expiry, corrupt
identity or changed ENV must never reopen bootstrap. Daemons never receive
MAIN_SECRET, root data keys or CA signing keys. Daemon pairing and accepted state
remain in its writable container layer with private permissions. Recreation loses
both. Webapp runtime credentials remain on tmpfs. There is no legacy credential
import or backward-compatibility requirement and no automatic operator-data deletion.

## 2. Safe changes, backup and database operations

- [ ] Implement failed-change rollback that preserves revocations, tombstones,
  owner binding and monotonic history. Do not recover an older insecure generation
  after a committed security change.
- [ ] Provide consistent database backup and explicit authenticated restore using
  the separately retained external unlock secret. Validate stale histories against
  surviving daemon state, with operator procedures for lost local state.
- [ ] Implement restore/recovery handling for lost or rolled-back DB and daemon
  histories. Stop both sides before recovery. Reconstruct later revocations and
  tombstones from authoritative records or retire affected instances and issue new
  CAs, IDs and profiles. Never fast-forward a stale sequence or revive revoked IDs.
- [ ] Add validated SQLite-to-MySQL transfer, preserving encrypted credentials,
  instance identities, grants, revocations, sequences and tombstones. Changing the
  configured driver alone performs no transfer.
- [ ] Document and rehearse upgrade, rollback, restore and daemon replacement,
  accounting for container-layer state loss and external unlock-secret retention.
  Cover interrupted operations, retries, DB/network outages and both DB modes.
- [ ] Define a safe capacity/migration policy for the 256 permanent identity and
  tombstone limit before introducing cleanup. Preserve terminal deletion and stale
  replay rejection. Never erase tombstones to reuse UUIDs.

Recovery must account for surviving daemon history. Losing both database and daemon histories removes stale-restore detection.

## 3. Release preparation and acceptance

- [ ] Pin application build/runtime images, MySQL and dependency/package versions
  to reviewed tested versions and immutable digests where applicable. Establish
  reproducible builds using the selected Ubuntu-packaged dependency approach.
- [ ] Add bounded container/service log retention and measured resource limits.
  Exercise sustained load and expected instance/device counts.
- [ ] Reduce daemon/OpenVPN privileges where compatible with required networking.
  Validate capability isolation, TUN/forwarding and graceful shutdown afterward.
- [ ] Review exposed surfaces and dependencies, including authentication, roles,
  sessions, CSRF, private control API, request bounds, secret handling and isolation.
- [ ] Broaden real-client acceptance for revoked, disabled and wrong-instance
  identities, grant changes and retained rejection across outages/restarts.
- [ ] Validate supported-client behavior, including native Windows Block Outside
  DNS enforcement and DNS reachability/platform documentation. Keep this release
  acceptance separate from the completed field propagation checks.
- [ ] Validate a fresh standalone Linux Docker host in SQLite and MySQL modes,
  including installation, actual VPN traffic, inter-instance/control isolation,
  failure recovery, shutdown, backup restore, upgrade and rollback.
- [ ] Confirm supported client versions, CPU architectures, subnet allocation,
  expected capacity and split-tunnel requirements for release. Validate external
  client endpoint and router/host port-forwarding deployments, selected UDP/TCP
  publications and required IPv6 forwarding/reachability.
- [ ] Complete operator/release instructions with the implemented lifecycle and
  recovery procedures and record acceptance evidence against the final images.

## 4. VPN group deletion

Status: implemented and accepted on SQLite and MySQL (2026-12-11). Groups & access
and the group editor provide confirmed deletion through the existing membership
services. The preview is updated; broader backup/restore work in section 2 remains open.

### 4.1. Interface and confirmation

- [x] Add **Delete group** to each Groups & access row and the group editor for
  administrators and operators, matching existing group-management permissions.
  Keep the action visually distinct from **Remove selected**, which only changes
  draft members or instance grants. Viewers cannot delete groups.
- [x] Open a confirmation page naming the saved group, its members and granted
  instances. Explain that users and instances remain, while the group and its
  membership/grant links are removed. Show which users lose their final grant to
  each instance and how many active device certificates would be revoked.
  Include explicit **Delete group** and **Cancel** controls; visiting or cancelling
  this page must not change data. Unsaved editor changes are not part of deletion.
- [x] Submit confirmation through a dedicated CSRF-protected POST endpoint with
  server-side authorization. Recalculate affected access at commit time; the
  confirmation page is a preview, not an authoritative snapshot of permissions.
  Redirect to Groups & access after success, preserving its reactive filter behavior.

### 4.2. Transactional access removal and delivery

- [x] Add a deletion service in `webapp/src/control/services.py`, invoked by the
  authorized view through `webapp/src/control/views.py` and `ianitores/urls.py`.
  Acquire the existing `ControlLock` inside a database transaction, reload the
  group, delete its membership/grant links and group record, then evaluate lost
  grants using the existing `has_grant` / `revoke_lost_grants` path.
- [x] Revoke unrevoked device certificates only where the user no longer has
  access through any remaining group. Preserve access and certificates supplied
  by another group. Retain VPN users, management accounts, instances, device
  certificate records, existing revocations, credential history and audit history.
  Recreating a same-named group must never undo a revocation.
- [x] Generate revised CRLs and revisioned bundles for affected instances in the
  same transaction, using the existing delivery path. Roll back the complete
  deletion if revocation, bundle generation or audit recording fails. Do not make
  daemon network calls inside the transaction. Existing VPN restart/disconnection
  behavior for updated CRLs must remain intact.
- [x] Record one deletion audit event containing the actor and deleted group's ID
  and name, without private credentials. Treat repeated confirmation of an already
  deleted group as a harmless already-deleted result, without duplicate revocations,
  bundle revisions or deletion events. Serialize concurrent membership edits and
  deletion through the same lock.
- [x] Show committed removal separately from daemon enforcement: revocation delivery
  can be pending or fail while a daemon is offline. Do not report remote access as
  revoked until the existing application observations confirm it; do not restore
  deleted grants or revoked certificates following a delivery failure.

### 4.3. Validation and preview handoff

- [x] Add meaningful SQLite/MySQL tests for empty and populated group deletion,
  final-grant revocation, overlapping groups preserving access, multiple devices,
  unaffected instances/users, already-revoked certificates and retained history.
  Verify atomic rollback on a simulated bundle-generation failure, repeated POSTs,
  and permission changes between confirmation and commit.
- [x] Test administrator/operator success, viewer and anonymous denial, CSRF
  rejection, non-mutating confirmation GET, cancellation, stale confirmations and
  concurrent edit/delete behavior. Verify both deletion entry points and correct
  distinction from draft **Remove selected** actions.
- [x] Exercise the real Apache/controller/two-daemon flow with disposable groups
  and device profiles: delete a final grant, verify revised CRL application and
  client rejection, and verify an alternate-group client still connects. Include
  an offline-daemon case showing pending enforcement and safe convergence after
  reconnection. Keep the existing seeded preview intact during these checks.
- [x] Rebuild and refresh the preview webapp after tests pass, preserving MySQL and
  paired daemon state. Verify the groups list, editor, confirmation and audit pages
  over authenticated HTTPS. Record implementation, validation and known limits in
  the maintained documentation and ALTC; mark these items complete only when verified.

## Deferred feature candidates

These ideas require separate scope approval before implementation.

- WireGuard and its configuration controls, authenticator/MFA integrations.
- Multi-host scheduling, high availability, automatic failover and live moves.
- SSO and self-service enrollment.
- Full-tunnel internet egress after NAT and control-network isolation validation.
- TAP bridging, arbitrary OpenVPN configuration imports, plugins and per-group
  traffic policies.

## Source documents

Consolidated requirements came from the [project scope](project-plan.md),
[credential design](credential-bootstrap-plan.md), [configuration reference](instance-configuration-plan.md),
[architecture](architecture.md), [deployment guide](deployment.md),
[webapp guide](webapp.md), [daemon guide](daemon.md), [current API contract](api/daemon-v2.md)
and the retired API's permanent-identity capacity boundary. Agent context supplied
the coverage audit, implementation status and separately deferred candidates.
