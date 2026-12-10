# Open implementation tasks

This is the maintained register of unresolved implementation and acceptance work.
Deferred feature candidates require separate scope approval.

## 1. Credential lifecycle and deployment cleanup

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
  Keep MAIN_SECRET vault startup and internally managed runtime paths.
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
