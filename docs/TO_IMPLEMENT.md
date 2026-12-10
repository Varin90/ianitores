# Open implementation tasks

Consolidated on 2026-12-10 from the project, credential and configuration plans,
component/deployment/API guides and agent context. This is the maintained register
of open work. Check items off only with implementation and relevant evidence.

The current implementation includes the encrypted database vault, first-start
HTTPS, multi-daemon enrollment with unique peer credentials, durable snapshots,
offline VPN restart, attached-network routing controls and ten basic/seventeen
advanced fields. Earlier M1–M6 and B1–B5 plans combine completed and open work.
Only their unresolved implementation and acceptance requirements appear here.
Historical Go/Nginx proposals and mockup delivery warnings are superseded.

## 1. Field-to-configuration propagation checks

- [x] Check every editable field through the management form using one valid
  non-default value for each text/number/select field and both states of every
  checkbox. Use a few compatible configurations where settings conflict.
- [x] Assert explicit expected values against the daemon's saved accepted policy
  and generated `server.conf`, as applicable. Check Endpoint in the client profile
  and Name/Description in management metadata. Check enabled Block Outside DNS and
  policy-only Inter-Client Routing and Allow Attached Network Routing. Verify
  private material references without printing private contents.
- [x] Maintain a field checklist identifying an explicit assertion for all fields.
  Reuse existing assertions and add missing ones.

Completed 2026-12-10 in `dockers/tests/test_configuration_delivery.py`.
`FIELD_OUTPUTS` maps all 27 fields to assertions and guards against newly added
fields being missed. Tests POST create/edit forms, generate actual controller
snapshots, accept and persist them through the daemon receiver, and inspect its
materialized files. UDP on/off/on and TCP cases cover compatible values, both
checkbox states and capped/uncapped device admission. No VPN process or HTTP
transport is needed for these unit checks. Run `dockers/tests/configuration_unit.py`
with Python and Docker using existing component images; the runner includes the
27 existing webapp tests. All 30 tests passed on SQLite and MySQL 8.4.

Basic fields are Name, Description, Endpoint, Port, Subnet, Allowed destinations,
DNS servers, Max clients, Keepalive interval and Keepalive timeout.

Advanced fields are Protocol, Bind Address, Enable IPv6, DH Param Bits, Encryption
Cipher, Hash Algorithm, DNS Search Domain, Tunnel MTU, MSS MTU, Fragment MTU,
Allow Multiple Devices, Max Devices, Enable Debugging Output, Block Outside DNS,
Inter-Client Routing, Multihome and Allow Attached Network Routing.

This task follows the user's limited verification request. Completion requires
field/value delivery assertions. Algorithm/size variants, exhaustive combinations,
traffic behavior, native Windows DNS enforcement and another restart/failure
matrix are outside this task.

## 2. Multiple daemons and operator lifecycle

- [x] Extend the singleton registry to multiple daemons. Provide an administrator
  Daemons view with name, stable UUID, approved API origin/DNS names, enrollment
  state, last contact and revoke/replace actions.
- [x] Add explicit instance-to-daemon assignment and per-daemon controller
  sequences, boot IDs, observations, delivery work and tombstones. Migrate the
  existing single-daemon installation to its default assignment while preserving
  history. Keep identity limits and host reservations per daemon. Document subnet
  allocation across hosts separately from local collision checks.
- [x] Deliver only assigned instances and relevant tombstones. Keep one supervised
  controller with bounded per-daemon work and failure isolation. Demonstrate two
  daemon containers receiving distinct tokens and assignments, with a failing
  daemon unable to block delivery to another.
- [x] Implement authenticated administrator revoke, replacement and recovery
  operations, including explicit address/owner changes and container recreation or
  upgrade. A confirmed old registration must reject shared-token re-enrollment.
  Preserve revoked registrations and security history. Provide a controlled way to
  correct pinned initial inputs for an unprovisioned daemon without treating
  corrupt/provisioned state as fresh.
- [x] Verify approved endpoint and new boot over mTLS before activating enrollment
  or delivering assigned bundles. Reject simultaneous live boots and identity
  replacement while the previous boot remains reachable. Unreachability alone
  must never authorize takeover. Distinguish response issuance, durable local
  provisioning and unique-token confirmation, retaining idempotent lost-response
  recovery.
- [x] Validate configurable management destinations with HTTPS scheme/port rules,
  no redirects, metadata/link-local rejection and deployment-configured allowed
  networks. Preserve intended Docker/LAN destinations and administrator-approved
  origins. Daemon-supplied origins must never override approval.
- [x] On daemon revocation, stop delivery and reject its credentials. Request stop
  when reachable and expose unconfirmed shutdown when unreachable. Distribute
  revocation/trust generations and bound credential lifetime.
- [x] Extend multi-daemon/replacement acceptance for wrong, revoked and cross-daemon
  credentials, owner changes through ENV, wrong HTTPS trust, concurrent boot,
  interrupted enrollment and corrupt local identity. Reuse existing rejection and
  offline-recovery evidence where it already covers the requirement.

Automatic failover and live instance moves are outside the accepted scope. Reject
active moves. Any separately approved migration design must require stop
acknowledgment/fencing and node-specific tombstones before another daemon starts
the instance. Remote shutdown requires connectivity, and live-boot checks alone
cannot fence a partitioned host holding copied credentials.

Completed 2026-12-10. See [daemon management](daemon-management.md) for the
implemented operator workflows and endpoint restrictions. The default singleton's
assignment and sequence/history migrate intact. Eight active registrations have
independent assignments, delivery and failures; revocations use separate workers.
Replacement retains the old registration/tombstones, requires shutdown confirmation
or explicit external fencing, and creates a new UUID. Instance assignments are
immutable: recreate instances/profiles on the replacement; no live moves or
automatic migration/failover. Revocation generations are terminal; certificates
remain bounded to 90 days. Automatic renewal and staged trust/token rotation stay
in section 3.

Validation: 43 management/field-delivery and migration unit tests passed on each of
SQLite and MySQL; all 24 daemon tests passed including real OpenVPN. Disposable Apache plus two genuinely
enrolled daemon containers demonstrated distinct tokens/assignments, independent
outage recovery, wrong-token/trust/boot rejection, durable revocation and explicit
replacement. Current test details are recorded with the implementation evidence.
The existing preview containers and data were not changed.

## 3. Credential lifecycle and deployment cleanup

- [ ] Add automatic browser, controller and daemon leaf-certificate renewal before
  expiry, using authenticated current identities. Stage current/pending generations
  with bounded overlap, verify replacement before retiring old credentials, and
  explicitly reload listener/client TLS contexts. Replace browser runtime files
  atomically and gracefully reload Apache while preserving its root CA.
- [ ] Add automatic instance server-certificate and CRL renewal and control-CRL
  reload. Preserve revoked serials and current expiry enforcement. Expose expired
  or unrenewable control state while allowing locally valid VPN recovery.
- [ ] Implement staged control CA/trust rotation with dual trust, confirmed rollout
  and old-trust removal. Persist bounded credential/trust generations.
- [ ] Add per-daemon peer-token rotation with current/pending generations and
  confirmed delivery, authenticated as the saved owner.
- [ ] Expose an operational MAIN_SECRET rotation workflow around the existing
  tested root-key rewrap primitive. Preserve the root, application identities and
  encrypted payloads. Treat root-data-key rotation as a separate operation with an
  explicit scope and procedure.
- [ ] Document and validate coordinated INIT_TOKEN deployment rotation. Provisioned
  peers retain unique credentials across restarts. Fresh peers use the new shared
  input. Keep independent secret domains and exclude secrets from logs and UI.
- [ ] Add administrator-authenticated import/replacement of a trusted browser
  certificate, storing private material encrypted in the DB. Handle hostname/SAN
  changes with explicit replacement and trust continuity. Initially keep external
  certificate renewal operator controlled.
- [ ] Remove residual `IANITORES_DATA_KEY_FILE`, `IANITORES_CONTROL_CA_FILE`,
  `IANITORES_CONTROL_CERT_FILE`, `IANITORES_CONTROL_KEY_FILE` branches and
  `init-secrets` scaffolding, updating tests, Compose and operator instructions.
  Keep MAIN_SECRET vault startup and internally managed runtime paths. External
  browser/daemon TLS certificate/key path inputs are already removed.
- [ ] Add expiry, outage, rotation and rejection acceptance in both database modes,
  including failed/staged rollout, Apache reload, identity-preserving rewrap,
  replacement and recovery. Confirm APIs against existing Ubuntu-packaged
  dependencies before introducing dependencies or requesting host upgrades.

Shared INIT_TOKEN is usable only before provisioning. Outage, expiry, corrupt
identity or changed ENV must never reopen bootstrap. Daemons never receive
MAIN_SECRET, root data keys or CA signing keys. Daemon pairing and accepted state
remain in its writable container layer with private permissions. Recreation loses
both. Webapp runtime credentials remain on tmpfs. There is no legacy credential
import or backward-compatibility requirement and no automatic operator-data deletion.

## 4. Safe changes, backup and database operations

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

Existing durable snapshots already restore valid running intent offline and retain
stopped/deleted/revoked intent. This work concerns operator data operations beyond
ordinary restart. Losing both histories removes stale-restore detection.

## 5. Release preparation and acceptance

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
  acceptance separate from the limited field propagation task above.
- [ ] Validate a fresh standalone Linux Docker host in SQLite and MySQL modes,
  including installation, actual VPN traffic, inter-instance/control isolation,
  failure recovery, shutdown, backup restore, upgrade and rollback.
- [ ] Confirm supported client versions, CPU architectures, subnet allocation,
  expected capacity and split-tunnel requirements for release. Validate external
  client endpoint and router/host port-forwarding deployments, selected UDP/TCP
  publications and required IPv6 forwarding/reachability.
- [ ] Complete operator/release instructions with the implemented lifecycle and
  recovery procedures and record acceptance evidence against the final images.

Historical validation includes 27 webapp tests on each DB, 21 daemon tests and
selected real Docker Desktop Linux traffic/recovery scenarios on 2026-12-08.
Those results establish partial acceptance. They were not rerun during consolidation
and do not establish every field's propagation or production-host readiness.

## Deferred feature candidates

These ideas require separate scope approval before implementation.

- WireGuard and its configuration controls, authenticator/MFA integrations.
- Multi-host scheduling, high availability, automatic failover and live moves.
- SSO and self-service enrollment.
- Full-tunnel internet egress after NAT and control-network isolation validation.
- TAP bridging, arbitrary OpenVPN configuration imports, plugins and per-group
  traffic policies.

TCP and IPv6 are already implemented advanced options. The duplicate Restrict
Routing switch remains excluded because mandatory destination allowlisting already
provides that protection.

## Source documents

Consolidated requirements came from the [project scope](project-plan.md),
[credential design](credential-bootstrap-plan.md), [configuration reference](instance-configuration-plan.md),
[architecture](architecture.md), [deployment guide](deployment.md),
[webapp guide](webapp.md), [daemon guide](daemon.md), [current API contract](api/daemon-v2.md)
and the retired API's permanent-identity capacity boundary. Agent context supplied
the coverage audit, implementation status and separately deferred candidates.
