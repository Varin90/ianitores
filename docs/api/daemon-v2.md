# Daemon API v2: complete authoritative snapshots

This replaces v1; `/v1/*` endpoints are no longer served. The controller runs in
the webapp container. The daemon has no database connection or durable instance
state. HTTPS 9443 is private; authenticate using a dedicated control CA, server
DNS SAN `openvpn`, and client DNS SAN `ianitores-webapp`. Both parties verify TLS.
Browser sessions and VPN client certificates do not authorize this API.

Provisioned daemons additionally require `Authorization: Bearer UNIQUE_PEER_TOKEN`
on every API request. This token is issued through verified HTTPS enrollment,
stored encrypted in the management DB and saved in the daemon's private writable
container layer. The shared init token never authorizes control requests. Initial
enrollment and registration are described in [deployment](../deployment.md).
The saved pairing survives ordinary restarts; desired snapshots remain boot-scoped
until durable VPN-state recovery is implemented.

## Status

`GET /v2/status` returns:

```json
{
  "api_version": 2,
  "boot_id": "canonical-uuid-generated-at-each-daemon-start",
  "controller_id": null,
  "sequence": 0,
  "instances": []
}
```

After synchronization, `controller_id` identifies the bound controller and
`sequence` is the latest accepted snapshot. Instance reports contain `id`,
`desired_state`, `observed_state`, `accepted_revision`, `applied_revision`,
`error`, `restart_attempts`, and `observed_at` (UTC ISO timestamp or null).
Observations are `unknown`, `stopped`, `starting`, `running`, `stopping`, or
`failed`. A deleted instance reports observed `stopped` after cleanup. No key,
configuration file, certificate subject, or raw OpenVPN output is returned.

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
`server.crt`, `server.key`, and `crl.pem`, each at most 65536 encoded bytes.
Each corresponding manifest entry has exactly `name`, `bytes` (integer encoded
size), `sha256` (hex content digest), `mode` (`0600`), and `private` (boolean,
true only for `server.key`). No CA signing key is permitted. Deletion uses an
empty map/list and null restart ID; network policy is retained for DB history
but is not applied. Deletion is terminal for that UUID.

Network policy has exactly `port`, `subnet`, `allowed_destinations`, `dns_servers`,
`max_clients`, and `keepalive` (`interval`, `timeout`). Bounds remain deliberately
narrow: published UDP ports, RFC1918 IPv4 /16../28 TUN, at most 32 explicit split
destinations, four DNS addresses within those destinations, at most 1024 clients
and subnet capacity, 5..120s keepalive interval, 15..600s timeout, at least three
intervals. Reject special/default/overlapping/container-connected destinations,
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
regressing CRL issue times are rejected within a boot. Structurally valid expired
trust may be accepted so an expired sibling cannot block another instance's
revocation update; reconciliation refuses to run it and records failure.

The snapshot contains every DB instance, including all tombstones. An instance
accepted during a boot cannot subsequently be omitted. New revisions must
increase; an identical instance retry is allowed. A higher snapshot sequence
does not restart unchanged instances. A changed restart UUID, policy or PKI
restarts only that instance. Applying a changed CRL disconnects its clients.

All bundles, PKI and reservations validate before a single in-memory commit.
Acceptance and process reconciliation share a lock. Existing VPNs continue on
rejection; no subset of the snapshot is accepted.

| Result | Meaning |
| --- | --- |
| 202 | Snapshot accepted in this boot; application is asynchronous |
| 200 | Exact same-sequence/content retry |
| 409 | Wrong boot/controller, stale sequence/revision, changed retry, missing tombstone or reservation conflict |
| 422 | Invalid bundle, policy, trust signature/regression, or JSON |
| 413 / 415 | Oversized body / wrong content type |
| 403 | Valid control chain but unauthorized client SAN |
| 503 / 504 | Bounded admission/deadline reached; retry after reading status |

Acceptance is **not durable**. Never reuse an ACK or applied revision from a
previous boot. Delayed requests carry the old boot ID and are rejected. The
first snapshot binds a boot to one controller identity. The webapp derives that
identity from its external data key and stores increasing snapshot sequences,
bundles, tombstones, restart intent and observations in its database. It captures
each complete snapshot under the same DB lock as UI mutations, sends outside the
transaction, and records only matching-session/sequence responses. Errors mark
runtime state unknown and leave durable desired work for retry every two seconds.

## Restart and backup recovery

A daemon restart starts empty. Valid local VPNs survive a controller outage;
a restarted daemon needs the controller/database to redeliver before any starts.
Expired trust always stops a running VPN, including during controller outages.
Only restricted tmpfs holds instance files/sockets; shutdown deletes working
files. No `daemon_data`, desired.json or daemon-volume backups are used.

If the live daemon sequence exceeds the database sequence, the controller refuses
to fast-forward: investigate a restored/stale database or a second controller.
A stateless daemon cannot independently detect a stale DB after **both** have
restarted. A backup restore is therefore an explicit recovery operation, never
an automatic restart procedure: stop controller and daemon before restoring;
recover every subsequent revocation/tombstone from authoritative records, or
retire the affected instances and issue new instance CAs/IDs/profiles. Then start
the controller and a fresh daemon boot. Do not reconnect old authority bundles
from an unverified backup. Automated rollback-safe restore/transfer is not yet
implemented; no cross-boot anti-rollback guarantee is claimed.
