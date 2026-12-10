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
    Daemon --> Saved[Private container-layer accepted snapshots]
    Daemon --> Temp[Temporary process files and sockets]
    Daemon -->|Spawn, signal, keep alive| VPN[OpenVPN processes]
    Client[VPN clients] -->|Published UDP or TCP ports| VPN
    VPN --> Firewall[Per-instance allowlist / NAT]
```

## Ownership

The webapp is the only database client. The database owns settings, users/groups,
grants, certificate/revocation history, encrypted CA/server keys and complete
bundles, desired revisions/restart intent, deletion tombstones, controller sequence
and recorded observations. SQLite is embedded with a local volume; optional
MySQL8.4 adds a third container and private database network. The daemon has no
DB credentials, Docker socket or persistent instance volume.

External application secrets are webapp-only MAIN_SECRET and shared first-enrollment
INIT_TOKEN. The encrypted DB vault owns browser/control TLS and issues unique peer
credentials. The control CA signing key stays in management.
The daemon never receives instance CA private keys. Device keys are issued
only in a one-time profile download and are not saved to the database. All server
bundle contents and instance signing keys are authenticated-encrypted in the DB.

## Mutation and delivery

Django forms validate typed settings. A singleton DB row serializes reservations,
instance changes and security-sensitive grant/revocation writes. Every change
stores its desired revision and complete bundle in the same transaction. Lost
final grants/disabled users revoke device certificates and update signed full
CRLs transactionally. Retirement preserves UUID history/tombstones and releases
its port reservation. Management identities and VPN identities are separate.

The controller captures each daemon's assigned bundles and tombstones under that
same lock, allocating a durable increasing sequence per daemon. Eight delivery
workers isolate active hosts; two separate workers retry terminal revocations.
It sends outside the DB
transaction over mutually verified TLS, then records only matching boot/sequence
observations. It retries every two seconds without a broker. Accepted and applied
revisions are distinct. Errors mark observations unknown; desired work remains in
the DB. [Daemon management](daemon-management.md) defines immutable assignments,
boot verification, endpoint restrictions and explicit replacement/fencing.
Apache hosts WSGI; a small parent supervises Apache and the controller,
stopping both if either exits unexpectedly. Docker init handles orphan reaping.

The daemon exposes [API v2](api/daemon-v2.md). It restores accepted state with a fresh
boot UUID, accepts only the matching boot ID and one controller identity, rejects stale
sequences/revisions, and requires complete snapshots including known tombstones.
It validates the entire snapshot before a durable commit and memory publication. A shared lock
prevents acceptance from changing files/policy during process reconciliation.
Complete owner-bound generations are stored before ACK, retaining sequences,
revisions, tombstones and trust history across restart. Observations are recomputed.

## Configuration and runtime

Webapp-generated bundles contain only server.conf, ca.crt, server.crt, server.key
and crl.pem, plus optional dh.pem/tls-auth.key. The daemon verifies names, byte counts/hashes/modes, exact supported
directives/file references, policy correspondence, single-CA trust/signatures,
server key/purpose, CRL regression and network reservations. Hashes alone cannot
authorize executable directives. It writes the supplied files into restricted
tmpfs and executes that supplied configuration with its bundle directory as cwd.

One asyncio supervisor owns foreground process groups. It detects initialization,
keeps output draining with bounded memory, recovers crashes with backoff and
stops/reaps children before firewall cleanup. Changed config/CRL/restart intent
restarts only that instance; unchanged retries do not restart. Trust expiry stops
an affected instance even when the controller is offline. Stopped instances retain
reservations; deleted instances have no runtime files.

Routed IPv4 TUN supports UDP/TCP, optional derived private IPv6 pools and explicit
split destinations. Container
firewall/NAT enforces the route allowlist and prevents tunnel input to the daemon,
unauthorized destinations and other instances. No raw uploads, plugins/scripts,
full tunnel, DCO, compression, per-user route policy or Docker API access.
Optional device limits use certificate-bound user mappings and the private OpenVPN
Unix management API for admission, without executable hooks.

Network policy includes per-instance **Allow Attached Network Routing**
checkbox, default off. Preserve current destination blocking for all directly
attached networks when off; opt-in permits only explicitly allowed destinations on
those networks, including other containers. This is not limited to management/DB
services. Always reject overlapping VPN client pools and retain service
authentication/private control API protection. Persist and deliver the option as
part of the revisioned policy and durable offline state. Disabling it with conflicting
routes commits blocked intent and stops that VPN until routes are corrected.
The [configuration reference](instance-configuration-plan.md) describes its
deployment boundaries.

Instance configurability keeps current editable settings visible as basic
options and places new controls in **Advanced Options**, collapsed by default.
This includes the attached-network checkbox; WireGuard/authenticator settings are
excluded. Native details/summary disclosure works without JavaScript and opens for
advanced errors; hidden values survive edits. The [configuration target](instance-configuration-plan.md)
defines the basic/advanced mapping and default preservation.

## Failure and recovery boundaries

Already-running instances continue through a controller/DB outage while trust
is valid. Daemon restart restores valid last accepted intent without management or
the DB. Webapp restart preserves desired state in the database;
controller retries and boot-bound observations prevent stale ACKs from counting.

A live daemon refuses stale revisions, deleted-ID reuse and revoked-serial rollback.
The controller refuses a database sequence behind retained daemon history,
including after restart. Losing/rolling back both histories loses this protection.
[Explicit backup recovery rules](api/daemon-v2.md#restart-and-backup-recovery)
require reconstructing later revocations/tombstones or retiring affected instances
and issuing new CAs/IDs/profiles before reconnecting.

The deployment uses a read-only webapp root, writable daemon layer for private
state, restricted runtime tmpfs, no-new-privileges, no
capabilities for webapp UID10001, and only NET_ADMIN plus TUN for the root daemon.
Browser health checks traverse Apache/Django/DB; daemon health checks supervisor
progress through a private Unix socket. Health does not mean all VPNs are healthy.
See [deployment](deployment.md), [webapp](webapp.md) and [daemon](daemon.md) for
operations and test commands.
