# Architecture and implementation design

Status: architecture and migration plan. Apache/Django webapp, database models,
authentication/roles, PKI issuance and encrypted file-bundle generation are
implemented. Daemon delivery/testing are explicitly deferred. The existing daemon
API, persistence, supervision and firewall are implemented independently. Exact
current behavior is in [webapp operations](webapp.md), [daemon operations](daemon.md)
and the [daemon API contract](api/daemon-v1.md). Automatic rollback, targeted session disconnection,
and OpenVPN privilege dropping below remain future design, not current behavior.

Latest user-selected target: the webapp generates complete OpenVPN instance
configuration/file bundles, stores all persistent application data in its database,
and pushes bundles to the daemon. The daemon will validate/apply them using only
temporary runtime storage. Webapp generation/database ownership are implemented;
the daemon receiver/stateless changes remain future work. Existing descriptions
of daemon rendering, durable snapshots, local revision/tombstone persistence,
restart recovery and daemon-volume backups below describe the current design
being replaced. The [future implementation targets](daemon.md#future-implementation-targets-database-owned-instance-bundles)
define the planned migration and controller-dependent restart behavior.

## Boundaries

```mermaid
flowchart LR
    Admin[Administrator browser] -->|HTTPS| Web[Apache + Django webapp]
    Web -->|default| SQLite[(Local SQLite)]
    Web -->|optional| MySQL[(MySQL container)]
    Web -.->|Future delivery: private HTTPS / mutual TLS| Daemon[Python daemon API + supervisor]
    Daemon -->|spawn, signal and monitor| VPN[OpenVPN processes]
    Client[VPN clients] -->|Published UDP ports| VPN
```

The webapp owns identities, groups, permissions, desired settings, PKI issuance,
and audit records. It is the only database client. The daemon owns actual
processes, instance files, management sockets, and networking inside its container.
It has no database credentials or Docker socket. Browsers never call its API.

Python is the selected daemon language; `asyncio` supervision with an `aiohttp`
API is implemented. The webapp uses Python/Django with user-selected Apache.
Apache handles browser TLS/static assets and hosts Django via mod_wsgi in the same
container. Apache owns WSGI worker lifecycle; no second application server process
or proxy service is required. Loopback HTTP8080 is restricted to health checks.
Docker init forwards signals and reaps orphaned children.

The management API and OpenVPN's management interface are different interfaces.
Ianitores uses authenticated HTTPS between containers. OpenVPN management stays
on permission-restricted Unix sockets inside the daemon container; its protocol
does not provide its own transport encryption.
[OpenVPN management documentation](https://openvpn.net/community-docs/management-interface/).

## Desired state and reconciliation

Keep `desired_state` (`running` or `stopped`) separate from `observed_state`
(`stopped`, `starting`, `running`, `stopping`, `failed`, or `unknown`). Each
instance has an immutable UUID, increasing configuration revision, applied
revision, and optional restart-request identifier. Display freshness explicitly;
an unreachable daemon is unknown, not stopped.

1. A web transaction writes the settings, next revision, audit event, and pending
   delivery marker together. Never hold a DB transaction open during an API call.
2. The webapp's background loop pushes the latest desired revision and polls status.
   Retry with bounded exponential backoff; the database is the durable work queue.
3. The daemon authenticates, validates, and persists the revision atomically before
   acknowledging acceptance. Acceptance is distinct from successful application.
4. A per-instance loop renders a staged configuration and starts, stops, or replaces
   the child process. Report applied revision only after the configured readiness
   condition is met, including successful OpenVPN initialization.
5. If replacement fails, attempt the last working settings while retaining the
   newest revocations and security restrictions. Report the failed revision and
   actual running settings. Never restore revoked access as part of rollback;
   stop the instance if a safe rollback is impossible. Limit restart attempts so
   invalid settings cannot produce a tight crash loop.

Reapplying the same revision and body succeeds without duplicate processes. A lower
revision, or the same revision with different content, is rejected. Serialize
changes per instance and validate container-wide port/subnet reservations under
one lock. Persist a restart identifier so retrying a request does not trigger an
extra restart. Keep deletion tombstones so delayed updates cannot resurrect an
instance. UUIDs are never reused.

After a daemon restart, reload accepted snapshots and restart only instances whose
desired state is running. Stop all owned children on orderly container shutdown;
use process handles/groups and reap every child rather than trusting stale PID
files. Docker's init process handles orphan reaping. Do not use OpenVPN's own
background-daemon option or add systemd/supervisord.

Supervision and OpenVPN `keepalive` solve different problems: supervision recovers
failed server processes; OpenVPN keepalive detects dead peers. Both are needed.
Loss of the webapp or database must not tear down healthy VPN processes with valid
local trust material. New changes and revocations remain pending until delivery.

## Control API outline

| Endpoint | Purpose |
| --- | --- |
| `GET /v1/status` | Daemon identity/version, supported API version, bounded instance summaries |
| `GET /v1/instances/{id}` | Observed state, accepted/applied revision, freshness, last bounded error |
| `PUT /v1/instances/{id}/desired` | Idempotent desired settings, state, PKI material, restart ID, or deletion tombstone |

The [v1 contract](api/daemon-v1.md) defines the implemented JSON schema, error codes,
size limits and semantics. A successful durable acceptance returns `202`; identical already-accepted
requests may return `200`. Use `409` for conflicting revisions/reservations and
`422` for invalid settings. Never return private keys in status or error responses.

Mutual TLS is mandatory on every control endpoint. Validate the server's `openvpn`
DNS identity and the client's explicit `ianitores-webapp` certificate identity,
not just whether either certificate chains to a CA. Use a dedicated control CA
separate from VPN instance CAs. Requests have deadlines, bounded bodies, and strict
schema validation. No generic command, file-upload, or raw OpenVPN-directive API.

## Data model

| Entity | Important responsibility |
| --- | --- |
| Management account / session | Admin, operator, viewer role; password hash; expiring, revocable sessions |
| VPN user | Stable ID, display name, enabled/disabled state |
| Group / membership | Many-to-many VPN-user membership |
| Group-instance grant | Which instances a group's members may use |
| Instance | Daemon assignment, typed settings, UUID, revision, desired state, last observation |
| Device certificate | VPN user + device + instance, unique serial/common name, expiry and revocation |
| Instance PKI | CA, server certificate/key, control-channel key, CRL revision and expiry |
| Audit event | Actor, action, target, time, result; sanitized field changes |

Store pending delivery alongside the instance revision. Cached observations are
not authoritative configuration. Device certificates are instance-scoped: a
device needs a separate profile for each instance. Management roles never inherit
from VPN groups. Do not implement self-service account registration in the first
release.

Keep foreign keys and uniqueness constraints in both database schemas. Use
application-generated IDs and explicit UTC time handling. Isolate dialect-specific
DDL/upserts; test migrations and real queries against both engines from M1 onward.
SQLite-to-MySQL transfer is an explicit, validated export/import procedure with a
maintenance window, not simply changing an environment variable.

## PKI and revocation

The proposed baseline uses one CA per VPN instance. The webapp issues server and
client certificates using established X.509 libraries; only certificates issued
for that instance are accepted. User/group access controls certificate issuance.
Losing the final effective grant revokes every affected device certificate.

Store CA/server private material and reusable OpenVPN control-channel keys
encrypted in the webapp database, using an authenticated-encryption key supplied
outside the database. The daemon receives only what an OpenVPN server needs,
never the CA private key. Store its accepted private material with restricted
permissions on its persistent volume. A daemon-volume backup therefore also
contains secrets and needs protection.

Generate client private keys for a single authenticated profile download and do
not persist them. Use a POST-based issue/download flow, `Cache-Control: no-store`,
and no response-body logging. A lost download is replaced by revoking and issuing
a new device certificate. No private-key recovery feature is required.

Distribute updated CRLs through the revisioned API and disconnect matching active
sessions through the local management socket. A disabled web record alone does
not block a certificate at an offline daemon. Show revocation as pending until
the daemon confirms application. Maintain CRL renewal before expiry and reject
missing/expired trust material; stop an affected instance if necessary rather than
silently allow unverified clients. OpenVPN may allow connections when a configured
CRL is missing, so Ianitores must enforce file presence/validity itself.
[OpenVPN CRL behavior](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/).

## Process, configuration, and network restrictions

- Render only supported, typed settings. Reject newline injection, path traversal,
  unsupported algorithms, overlapping ports/subnets, arbitrary scripts, plugins,
  command paths, and free-form directives. Use UUID-derived file paths.
- Use `asyncio.create_subprocess_exec` argument arrays and a fixed OpenVPN executable,
  never `sh -c`. Drain child output without unbounded buffering or blocking the API.
  Stage files in the destination filesystem, set permissions, fsync, then rename.
  Separate private keys from public trust files that OpenVPN must reread after
  dropping privileges.
- The webapp runs as an unprivileged user with a read-only root filesystem. Only
  the daemon receives TUN access and networking capabilities. It may start as root
  inside its container, then start OpenVPN children with privilege dropping where
  tested. The daemon remains a privileged trust boundary.
- Use a private Docker control network plus a separate VPN egress network. Do not
  publish API, database, or management-socket ports, use privileged mode, share the
  host network, or mount the Docker socket.
- Set forwarding/NAT rules inside the container. Default-deny VPN access to the
  daemon API, Docker control/database networks, other instance subnets, and the
  management UI; allow only configured destinations. Routing alone is not isolation.
  Validate host/LAN/Docker subnet overlap at deployment because the daemon cannot
  discover every host route from its own namespace.
- Test the minimum capabilities with the actual OpenVPN/firewall build. Do not
  enable DCO or other kernel-module-dependent acceleration in the first version.

## Web security and operations

Use Argon2id password hashes with unique salts, opaque random session tokens
(store token hashes), session rotation, expiry, logout invalidation, login rate
limits, and role checks on every action. Use secure, HttpOnly, SameSite cookies,
CSRF defenses, escaped templates, and restrictive response headers. Bootstrap the
first admin explicitly; never ship a default administrator password.

Healthchecks probe local application readiness through a restricted local socket;
their CLI must not disable TLS verification or treat a running PID as ready.
Readiness should report the database/control loop state without declaring every
VPN failed because one instance failed. Docker health status alone does not restart
an unhealthy container: daemon supervision handles OpenVPN recovery, and a fatal
application failure exits so the container restart policy can act.

Log bounded, sanitized lifecycle events to stdout/stderr. Do not log full desired
documents, keys, profiles, passwords, session cookies, or raw management traffic.
Persist audit events in the web database. Bound instance counts, API bodies,
connection pools, retry queues, and retained error output.

Back up the web database, daemon volume, and encryption/bootstrap material as a
consistent recoverable set. Keep encryption keys separately protected. Use SQLite's
online backup mechanism or stop writes; do not copy only a live WAL database's main
file. Test restores. A controller restored behind the daemon's accepted revisions
must reconcile deliberately and preserve revocations, not reset revision counters.
Rotate browser TLS, control TLS, VPN certificates, and database passwords with
documented overlap/restart procedures before the first release.
