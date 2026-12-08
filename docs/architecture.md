# Architecture

Current implementation: Python/Django with Apache/mod_wsgi, a supervised controller
loop in the webapp container, and an independent Python/aiohttp daemon supervising
OpenVPN. Both custom images use Ubuntu 26.04. Plain HTML/CSS needs no frontend
build chain, broker, separate worker container or additional application server.

```mermaid
flowchart LR
    Browser[Administrator browser] -->|HTTPS forms| Web[Apache + Django]
    Web --> DB[(SQLite or MySQL)]
    Controller[Controller loop in webapp container] <--> DB
    Controller -->|Private HTTPS / mutual TLS: complete snapshots| Daemon[Daemon API + supervisor]
    Daemon -->|Accepted/applied observations + boot identity| Controller
    Daemon --> Temp[Restricted tmpfs bundles and sockets]
    Daemon -->|Spawn, signal, keep alive| VPN[OpenVPN processes]
    Client[VPN clients] -->|Published UDP ports| VPN
    VPN --> Firewall[Per-instance allowlist / NAT]
```

## Ownership

The webapp is the only database client. The database owns settings, users/groups,
grants, certificate/revocation history, encrypted CA/server keys and complete
bundles, desired revisions/restart intent, deletion tombstones, controller sequence
and recorded observations. SQLite is embedded with a local volume; optional
MySQL8.4 adds a third container and private database network. The daemon has no
DB credentials, Docker socket or persistent instance volume.

External deployment secrets are the DB encryption key, browser TLS pair, dedicated
control CA and each component's control TLS pair. The control CA signing key stays
offline. The daemon never receives instance CA private keys. Device keys are issued
only in a one-time profile download and are not saved to the database. All server
bundle contents and instance signing keys are authenticated-encrypted in the DB.

## Mutation and delivery

Django forms validate typed settings. A singleton DB row serializes reservations,
instance changes and security-sensitive grant/revocation writes. Every change
stores its desired revision and complete bundle in the same transaction. Lost
final grants/disabled users revoke device certificates and update signed full
CRLs transactionally. Retirement preserves UUID history/tombstones and releases
its port reservation. Management identities and VPN identities are separate.

The controller captures all current bundles and tombstones under that same lock,
allocating a durable increasing snapshot sequence. It sends outside the DB
transaction over mutually verified TLS, then records only matching boot/sequence
observations. It retries every two seconds without a broker. Accepted and applied
revisions are distinct. Errors mark observations unknown; desired work remains in
the DB. Apache hosts WSGI; a small parent supervises Apache and the controller,
stopping both if either exits unexpectedly. Docker init handles orphan reaping.

The daemon exposes [API v2](api/daemon-v2.md). It starts empty with a fresh boot
UUID, accepts only the matching boot ID and one controller identity, rejects stale
sequences/revisions, and requires complete snapshots including known tombstones.
It validates the entire snapshot before an atomic in-memory commit. A shared lock
prevents acceptance from changing files/policy during process reconciliation.
There are no durable daemon ACKs, snapshots or local revision recovery.

## Configuration and runtime

Webapp-generated bundles contain only server.conf, ca.crt, server.crt, server.key
and crl.pem. The daemon verifies names, byte counts/hashes/modes, exact supported
directives/file references, policy correspondence, single-CA trust/signatures,
server key/purpose, CRL regression and network reservations. Hashes alone cannot
authorize executable directives. It writes the supplied files into restricted
tmpfs and executes that supplied configuration with its bundle directory as cwd.

One asyncio supervisor owns foreground process groups. It detects initialization,
keeps output draining with bounded memory, recovers crashes with backoff and
stops/reaps children before firewall cleanup. Changed config/CRL/restart intent
restarts only that instance; unchanged retries do not restart. Trust expiry stops
an affected instance even when the controller is offline. Stopped instances retain
reservations; deleted instances have no runtime files. There is no automatic
rollback, targeted client-session control or privilege drop yet.

Only routed IPv4 TUN/UDP with explicit split destinations is supported. Container
firewall/NAT enforces the route allowlist and prevents tunnel input to the daemon,
control network and other instances. No raw uploads, plugins/scripts, full tunnel,
DCO, compression, IPv6 service, per-user traffic rules or Docker API access.

Planned network-policy refinement: per-instance **Allow Attached Network Routing**
checkbox, default off. Preserve current destination blocking for all directly
attached networks when off; opt-in permits only explicitly allowed destinations on
those networks, including other containers. This is not limited to management/DB
services. Always reject overlapping VPN client pools and retain service
authentication/private control API protection. Persist and deliver the option as
part of the revisioned policy, including planned offline state. Not implemented.
See [the implementation list](project-plan.md#planned-allow-attached-network-routing)
for deployment boundaries and acceptance checks.

Planned instance configurability keeps current editable settings visible as basic
options and places new controls in **Advanced Options**, collapsed by default.
This includes the attached-network checkbox; WireGuard/authenticator settings are
excluded. Current IPv4/UDP runtime remains unchanged until optional capabilities
are implemented end to end. The [configuration target](instance-configuration-plan.md)
defines the basic/advanced mapping, default preservation and acceptance checks.

## Failure and recovery boundaries

Already-running instances continue through a controller/DB outage while trust
is valid. A daemon restart needs the controller and authoritative DB to redeliver
before any VPN starts. Webapp restart preserves desired state in the database;
controller retries and boot-bound observations prevent stale ACKs from counting.

A live daemon refuses stale revisions, deleted-ID reuse and revoked-serial rollback.
The controller refuses a database sequence behind the live daemon. After both
restart, the stateless daemon cannot independently detect a restored stale DB.
[Explicit backup recovery rules](api/daemon-v2.md#restart-and-backup-recovery)
require reconstructing later revocations/tombstones or retiring affected instances
and issuing new CAs/IDs/profiles before reconnecting. Automated safe restore and
SQLite-to-MySQL transfer remain future release work.

The deployment uses read-only roots, restricted tmpfs, no-new-privileges, no
capabilities for webapp UID10001, and only NET_ADMIN plus TUN for the root daemon.
Browser health checks traverse Apache/Django/DB; daemon health checks supervisor
progress through a private Unix socket. Health does not mean all VPNs are healthy.
See [deployment](deployment.md), [webapp](webapp.md) and [daemon](daemon.md) for
operations, test commands and remaining release limits.
