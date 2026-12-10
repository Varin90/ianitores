# CA inventory and issuance policies

Credential lifecycle segments 1.1 and 1.2 are implemented. An administrator can open
**CA Management** in the main menu (`/administration/cas/`) and choose **Configure**
for the browser CA, control CA or an instance CA. Other management roles cannot
read or change these pages. Policy changes require CSRF protection and are audited.

The overview and detail pages show signed validity, current configuration, generation
history, affected instances/consumers, pending jobs, deadlines, redacted errors,
retries and acknowledgements. Confirmed runtime generations and observation times
are separate from DB intent; missing confirmation remains unknown. External sources
are identified separately. Automatic renewal, runtime staged trust rollout
and external HTTPS upload/path configuration remain later lifecycle segments in
[the implementation register](TO_IMPLEMENT.md#1-credential-lifecycle-and-deployment-cleanup).

## Database state and existing identities

Migration `0008_credential_lifecycle` adds versioned authority, policy, credential,
generation, job and rollout participant records. Issuer relationships, desired and
confirmed active references, retry/deadline fields and acknowledgements have durable
storage; execution of lifecycle jobs is not enabled yet. Unverified active references
remain empty rather than claiming delivery succeeded.

Migration `0009_ca_management_actions` adds authority quarantine, revocation reasons,
job base/dependency references, emergency mode and attempt/completion timestamps.

After authenticated vault unlock, bootstrap imports existing signed objects without
issuing replacement CAs or changing installation, daemon or instance identities.
Backfill is transactional and idempotent and includes existing revoked devices.
Schema migration itself needs no unlock secret and does not decrypt the vault.
New instance revisions, device issuance/revocation and daemon enrollment update the
inventory in their existing transactions. Historical generations remain protected.

Existing `Installation`, `Instance`, `Daemon` and device records continue to supply
the operational credentials in this segment. The new inventory mirrors those
DB-owned identities; later staged activation will connect lifecycle generation
selection to runtime consumers. CA keys are encrypted under the same vault root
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

Leaf and CRL validity must fit within configured CA validity. Rollout plus overlap,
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
daemon enrollment. CA/server/browser/controller replacement policy is persisted for
the later renewal engine; saving it does not refresh existing certificates.

Metadata comes from signed certificate/CRL contents, including validity intervals,
issuers, serials, fingerprints, SANs, key algorithm, CRL numbers and revoked serials.
The due time is the signed end minus one quarter of the signed lifetime. Remaining
time and percentage are computed when read. Displaying a due time does not enable
automatic renewal in this segment.

## Validation

The existing isolated `dockers/tests/configuration_unit.py` harness includes
`control.test_credential_inventory` alongside the management and field-delivery
suites, covering SQLite and MySQL. Nine additional tests cover migration preservation,
idempotent encrypted backfill, signed metadata/deadlines, policy validation/history,
new device/CRL/daemon issuance, permissions/CSRF, hidden fields and durable retry/ACK
records. The earlier daemon migration test now restores the latest schema afterward.

`control.test_ca_management` adds 19 tests for manual staging, same-key renewal
versus key rotation, CA/dependent signatures, revocation reasons and existing stop
paths, compromise quarantine, monotonic CRLs, stale requests, retry/cancellation,
authorization/CSRF, public downloads, status projection and exception redaction.

`webapp/tests/credential_bootstrap_smoke.py` runs inside a disposable webapp container
with `/tmp` and `/run/ianitores` tmpfs. It verifies real bootstrap twice, stable
inventory, runtime file permissions and administrator inventory rendering. It does
not touch a preview database or start remote daemons.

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
  key rotation requires the later authenticated CSR/client handoff and is not offered.
- **Refresh CRL** stages a signed CRL, preserving known revoked serials and advancing
  the number even after cancelled staging. This also supports a first control CRL;
  enforcement/reload on the control connection remains segment 1.4.
- **Revoke certificate** records an irreversible reason and timestamp. Device
  revocation uses the existing CRL/bundle path; daemon revocation uses its terminal
  owner-revocation path; VPN server revocation requests stop and prevents restart
  or new profile issuance. A revoked controller identity is blocked from normal
  outbound delivery. These local decisions do not prove remote disconnection.
- **Retire CA** blocks new issuance and records trust-removal work without deleting
  keys or history. **Declare CA compromised** additionally stages a new CA key and
  eligible descendants with no normal old-trust overlap. Both decisions are
  irreversible through cancellation; recovery requires explicit trust replacement.

Routine requests keep the operational credential fields and desired/confirmed
generation pointers unchanged. New material is staged, not automatically installed.
Jobs and participants identify required delivery/trust acknowledgements. **Request
delivery / retry** persists retry intent and reuses the same signed generation;
the actual delivery engine arrives in segment 1.4. **Cancel unactivated operation**
cancels a routine job and its dependent work only before any activation/acknowledgement.
Committed security decisions cannot be cancelled. Security actions supersede routine
pending work while retaining signed history.

CA quarantine prevents new managed issuance; instance quarantine prevents starts
and new profiles, and control CA quarantine blocks ordinary controller connections
and new enrollment issuance. Existing web HTTPS may continue serving its configured
certificate so the administrator can inspect/recover state. The UI explicitly reports
runtime trust removal and remote shutdown as unconfirmed. Unreachable daemons can
continue locally valid VPNs; compromised or retired trust may require external fencing
until the later rollout/recovery workflow has installed new trust. No bootstrap
fallback, verification bypass or confirmed remote stop is inferred from a DB update.
