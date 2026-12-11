# Daemon API v2: complete authoritative snapshots

This replaces v1; `/v1/*` endpoints are no longer served. The controller runs in
the webapp container. The daemon has no database connection; accepted intent
persists in its container writable layer. HTTPS 9443 is private; authenticate using
a dedicated control CA, server
SAN matching the administrator-approved daemon hostname/IP, and client DNS SAN
`ianitores-webapp`. Both parties verify TLS.
Browser sessions and VPN client certificates do not authorize this API.

Provisioned daemons additionally require `Authorization: Bearer UNIQUE_PEER_TOKEN`
on every API request. This token is issued through verified HTTPS enrollment,
stored encrypted in the management DB and saved in the daemon's private writable
container layer. The shared init token never authorizes control requests. Initial
enrollment and registration are described in [deployment](../deployment.md).
Pairing and snapshots survive ordinary restarts; removing the container loses both.

## Status

Status also contains `credentials`: the durably committed credential `revision`,
canonical `digest`, `server_fingerprint` (SHA-256) and saved `management_url`.
The controller independently checks the TLS socket certificate before accepting
this report. `trust_generation` advances with credential revisions.

## Credential delivery

`PUT /v2/credentials` uses the same saved-owner mTLS and unique bearer token as
snapshots. Its body contains the current `boot_id` and a `credentials` object:

| Field | Meaning |
| --- | --- |
| `revision`, `digest` | Independent monotonic revision and SHA-256 of canonical sorted JSON excluding `digest` |
| `controller_id`, `daemon_id` | Existing owner and registration UUIDs |
| `cert`, `key` | Issued daemon listener pair, preserving approved endpoint SANs |
| `control_ca`, `control_crl` | One or two approved public roots and one full signed CRL per issuer |
| `webapp_ca` | Bounded public management HTTPS trust |
| `webapp_url`, `webapp_fingerprint` | Approved management origin and expected browser leaf fingerprint |
| `trust_deadline`, `retiring_control`, `retiring_browser` | UTC cutoff and retiring CA fingerprints |
| `instances` | Instance UUID → approved CA fingerprints, retiring fingerprints and deadline |

This payload contains a daemon private key; never print request bodies. CA private
keys and the database encryption secret never reach a daemon. The complete owner
identity is atomically saved and fsynced before returning the credential report.
Exact retries are idempotent; changed same-revision bodies, stale boots/revisions,
owner changes and CRL regression are rejected. A lost ACK can be recovered by
probing the committed digest with the issued listener certificate.

Listener contexts reload after commit, and already-open connections also undergo
current certificate/CRL validation. Deadline enforcement runs locally while offline.
VPN CA-set changes require this durable approval before a snapshot can apply them.
Management-origin changes require verified TLS and the actual approved leaf key at
the replacement origin before the daemon saves it. Existing tokens are preserved.
See [CA management](../ca-management.md) for phase order and recovery limits.

## Status format

`GET /v2/status` returns:

```json
{
  "api_version": 2,
  "boot_id": "canonical-uuid-generated-at-each-daemon-start",
  "controller_id": null,
  "sequence": 0,
  "revoked": false,
  "generation": 1,
  "trust_generation": 1,
  "instances": []
}
```

After synchronization, `controller_id` identifies the bound controller and
`sequence` is the latest accepted snapshot. Instance reports contain `id`,
`desired_state`, `observed_state`, `accepted_revision`, `applied_revision`,
`error`, `restart_attempts`, `observed_at` (UTC ISO timestamp or null), and
`diagnostics` (bounded counters when debugging is enabled, otherwise null).
Observations are `unknown`, `stopped`, `starting`, `running`, `stopping`, or
`failed`. A deleted instance reports observed `stopped` after cleanup. No key,
configuration file, certificate subject, or raw OpenVPN output is returned.

The controller maintains separate sequences and assignments per daemon. Unique-token
boot confirmation must verify this endpoint over mTLS before normal delivery.

## Registration revocation

`PUT /v2/revoke` with JSON `{"generation": 2}` uses the existing mTLS identity and
unique token. Generations are integers 2..2^31-1 and cannot decrease. The daemon
persists a private owner-bound terminal marker, stops its VPN processes, then
returns `{"revoked": true, "generation": 2}`. Repeating the same generation is
idempotent. Ordinary status/snapshot requests are denied after revocation; the
authenticated revocation endpoint remains available for lost-response retries.
Revocation survives ordinary restart and prevents restoring running VPN intent.
Management displays unconfirmed shutdown until it receives the matching generation.
See [daemon management](../daemon-management.md) for replacement and fencing.

## Atomic snapshot

`PUT /v2/snapshot`, `Content-Type: application/json`, takes exactly:

```json
{
  "boot_id": "boot-id-from-status",
  "controller_id": "canonical-controller-uuid",
  "sequence": 1,
  "instances": [{"manifest": {}, "files": {}}]
}
```

The example's empty manifest is a placeholder for the full manifest below.
Maximum request body: 8 MiB. Maximum 256 identities including permanent deletion
tombstones, 16 non-deleted instances. Duplicate JSON fields, nonfinite numbers,
unknown fields, duplicate instances/files, and malformed types are rejected.

Each manifest has exactly `bundle_version` (integer 1), `instance_id` (canonical
UUID), `revision` (integer 1..2^53-1), `desired_state` (`running`, `stopped`, or
`deleted`), `restart_id` (canonical UUID or null), `network_policy`, and `files`.
The file map contains UTF-8 strings; no archives, binary payloads or extraction.

For a non-deleted instance the only filenames are `server.conf`, `ca.crt`,
`server.crt`, `server.key`, and `crl.pem`, plus `dh.pem` and/or `tls-auth.key` when configured,
each at most 65536 encoded bytes.
Each corresponding manifest entry has exactly `name`, `bytes` (integer encoded
size), `sha256` (hex content digest), `mode` (`0600`), and `private` (boolean,
true for `server.key` and `tls-auth.key`). No CA signing key is permitted. Deletion uses an
empty map/list and null restart ID; network policy is retained for DB history
but is not applied. Deletion is terminal for that UUID.

Network policy requires `port`, `subnet`, `allowed_destinations`, `dns_servers`,
`max_clients`, and `keepalive` (`interval`, `timeout`). Optional fields/defaults in
`daemon/src/ianitores_daemon/options.py` cover protocol, binding, IPv6, DH/cipher/hash,
search domain, MTU/MSS/fragmentation, device limits, debug, DNS blocking, inter-client,
multihome and attached-network routing. Optional `devices` maps certificate CNs to
user UUIDs for connection-time admission. Bounds remain deliberately narrow:
published UDP/TCP ports, RFC1918 IPv4 /16../28 TUN and an optional derived private
IPv6 /64, at most 32 explicit split
destinations, four DNS addresses within those destinations, at most 1024 clients
and subnet capacity, 5..120s keepalive interval, 15..600s timeout, at least three
intervals. Reject special/default/overlapping destinations. Attached destinations
require `allow_attached_network_routing: true`. VPN client pools must never overlap
attached networks, regardless of that flag. Reject
and cross-instance subnet/interface/port collisions. Stopped instances reserve
their network resources.

The complete `server.conf` must match the restricted grammar in
`daemon/src/ianitores_daemon/openvpn.py:permitted_config`, including its policy,
relative PKI references, and `/run/ianitores/{uuid}.sock` management path. Exact
ordering/newlines are part of bundle version 1. Hashes alone cannot authorize
directives. No alternate paths, scripts, plugins, shell expansion, inline extra
keys, arbitrary options, DCO, compression or default-route pushes are accepted.
The daemon writes and executes the supplied files in their temporary directory;
it does not replace them with daemon-generated configurations.

Validate the self-signed issuing CA, directly issued server certificate, matching
key/purpose, and signed full CRL. CA replacement, removed revoked serials and
regressing CRL issue times are rejected across ordinary restarts. Structurally valid expired
trust may be accepted so an expired sibling cannot block another instance's
revocation update; reconciliation refuses to run it and records failure.

The snapshot contains every DB instance, including all tombstones. An instance
accepted by this daemon cannot subsequently be omitted, including after restart. New revisions must
increase; an identical instance retry is allowed. A higher snapshot sequence
does not restart unchanged instances. A changed restart UUID, policy or PKI
restarts only that instance. Applying a changed CRL disconnects its clients.

All bundles, PKI and reservations validate before a complete generation is committed
to disk and published in memory. An explicit transition disabling attached routing
can commit blocked intent with conflicting old routes: runtime validation stops
that VPN and reports the destinations to remove, preventing recovery of old access.
Acceptance and process reconciliation share a lock. Existing VPNs continue on
rejection; no subset of the snapshot is accepted.

| Result | Meaning |
| --- | --- |
| 202 | Complete snapshot committed durably; application is asynchronous |
| 200 | Exact same-sequence/content retry |
| 409 | Wrong boot/controller, stale sequence/revision, changed retry, missing tombstone or reservation conflict |
| 422 | Invalid bundle, policy, trust signature/regression, or JSON |
| 413 / 415 | Oversized body / wrong content type |
| 403 | Valid control chain but unauthorized client SAN |
| 503 / 504 | Admission/deadline reached or durable storage unavailable; inspect code/status |

Acceptance is **durable in this container's writable layer**, after file/directory
fsync and atomic replacement of one complete record. It contains files, desired
intent, controller/sequence/revisions, tombstones and trust history, bound to saved
owner credentials. Corrupt/missing committed state never falls back to an older
generation. Storage failures never ACK and stop supervision when publication is
uncertain. Canonical content ignores transport boot ID; exact retries with a new
discovered boot remain idempotent. Never reuse an old applied observation as proof
of running processes. Delayed old-boot requests are rejected. Controller identity
is retained across boots. The webapp derives that
identity from its stable vault root and stores increasing snapshot sequences,
bundles, tombstones, restart intent and observations in its database. It captures
each complete snapshot under the same DB lock as UI mutations, sends outside the
transaction, and records only matching-session/sequence responses. Errors mark
runtime state unknown and leave durable desired work for retry every two seconds.
Policy failures return bounded structured `code` and optional `instance_id`. The
webapp maps known codes to fixed safe messages for attached routing, pool overlap,
unavailable binding, storage failure and stale database history.

## Restart and backup recovery

### Owner token generations

`GET /v2/token` returns only `generation` and `boot_id`. `PUT /v2/token` accepts
`boot_id`, increasing integer `generation`, canonical 43-character URL-safe
random `token`, and a timezone-aware ISO `deadline`. Both require the existing
owner mTLS identity and an accepted unique peer token. The deadline must be
future and at most 86400 seconds away. Only the next generation is accepted;
same-generation retries require identical token/deadline. Old boots and changed
retries conflict. Revoked registrations cannot rotate. There is no bootstrap path.

The daemon atomically commits the token, previous token, fixed deadline and
original snapshot-binding input in its private identity before acknowledgement.
It accepts current and preceding tokens only until that deadline, then rejects
the preceding token even on existing TLS connections and during management outages.
The controller separately authenticates with the replacement before changing its
saved current token. The encrypted pending token survives a lost response/restart.
See [deployment secret operations](../secret-operations.md).

### Accepted state

A provisioned daemon restores its committed state, validates trust/current networks
and starts eligible VPNs without management/DB redelivery. Stopped/deleted intent
stays stopped/deleted. Observations and processes are recomputed for the new boot.
Expired trust always stops a running VPN, including during controller outages.
Private `/var/lib/ianitores-daemon/snapshots/snapshot.json` stores the complete
generation, with an initialized marker to detect missing committed state. Process
files/sockets remain temporary under `/run/ianitores` and are removed on shutdown.
No daemon data volume is required. Container recreation loses history and pairing.

If the live daemon sequence exceeds the database sequence, the controller refuses
to fast-forward: investigate a restored/stale database or a second controller.
Saved history protects across ordinary restarts. Losing/rolling back both daemon
and DB histories loses this protection. Backup restore is an explicit operation, never
an automatic restart procedure: stop controller and daemon before restoring;
recover every subsequent revocation/tombstone from authoritative records, or
retire the affected instances and issue new instance CAs/IDs/profiles. Then start
the controller and a fresh daemon boot. Do not reconnect old authority bundles
from an unverified backup. Losing both histories removes stale-restore protection.
