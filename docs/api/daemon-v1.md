> Historical contract: v1 endpoints are removed. Use [API v2](daemon-v2.md).
> The adjacent desired.schema.json describes only this retired typed protocol.

# Daemon API v1

Implemented by `daemon/src/ianitores_daemon/`. Private HTTPS on port 9443;
every endpoint requires a client certificate from the configured control CA and
the exact DNS SAN `ianitores-webapp` (configurable). Common-name matching alone
is insufficient. Clients verify the server's `openvpn` DNS SAN and control CA.
Minimum TLS version is 1.2. No unauthenticated remote health endpoint exists.

## Endpoints

| Method and path | Result |
| --- | --- |
| `GET /v1/status` | Version, API version and instance status array, including tombstones |
| `GET /v1/instances/{uuid}` | One status; 404 if unknown |
| `PUT /v1/instances/{uuid}/desired` | Durable desired-state acceptance, then asynchronous reconciliation |

PUT requires `Content-Type: application/json`. IDs are lowercase, canonical UUIDs.
Unknown fields, duplicate JSON keys, non-finite numbers, boolean integers, invalid
PEM and unsupported settings are rejected. Maximum body: 384 KiB. Request deadline:
15 seconds. Maximum concurrent authenticated handlers: 32; pending acceptances: 16.
Retry busy/deadline/network failures with backoff and the identical request.
A timed-out request can still commit; query status or retry idempotently.

## Desired document

`desired.schema.json` describes the structural contract. Semantic checks below
also apply. The schema contains no credentials or real private material.

```json
{
  "revision": 1,
  "desired_state": "running",
  "config": {
    "port": 1194,
    "subnet": "10.88.0.0/24",
    "allowed_destinations": ["192.168.50.0/24"],
    "dns_servers": ["192.168.50.53"],
    "max_clients": 32,
    "keepalive": {"interval": 10, "timeout": 60},
    "pki": {
      "ca_cert": "<PEM issuing CA certificate>",
      "server_cert": "<PEM server certificate>",
      "server_key": "<PEM unencrypted server private key>",
      "crl": "<PEM signed full CRL>"
    }
  }
}
```

Revisions are integers from 1 through 9007199254740991, increasing per UUID.
`desired_state` is `running`, `stopped`, or `deleted`. Running and stopped require
a complete configuration; stopping therefore retains configuration/trust material.
Optional `restart_id` is a UUID. A changed restart ID restarts a running instance.
An increased revision with identical configuration, state and restart ID updates
the applied revision without restarting. Retries with an identical body return 200;
new accepted revisions return 202. Same revision with different content and stale
revisions return 409.

Deletion contains exactly `revision` and `desired_state: "deleted"`. It stops the
process, removes runtime/configuration files and retains a durable tombstone.
Deleted IDs cannot be reused, even with a higher revision. An exact tombstone
retry returns 200. Capacity: 16 non-deleted instances and 256 total IDs/tombstones.
No tombstone garbage collection is implemented; reaching the limit requires a
future migration policy, never manual erasure to reuse UUIDs.

## Semantic validation

- UDP port must be in `IANITORES_ALLOWED_UDP_PORTS`, default 1194–1203; no duplicate
  reservations, even for stopped instances. Matching Compose publication is required.
- Subnet must be a canonical RFC 1918 IPv4 network, prefix /16 through /28.
  Subnets cannot overlap another instance or a directly connected container network.
  Interface names are derived from UUIDs; collisions are rejected.
- At most 32 canonical destination CIDRs. No default route, VPN subnet overlap,
  another instance's subnet, container-connected networks, loopback, link-local,
  multicast/reserved high ranges, or zero network. No full-tunnel mode in v1.
- Up to four IPv4 DNS servers, each within an allowed destination. Empty routes
  and DNS lists are valid; clients can authenticate but have no forwarded access.
- Client limit: 1–1024, further limited by subnet capacity. Keepalive interval:
  5–120 seconds; timeout: 15–600 seconds and at least three intervals.
- One self-signed issuing CA with CA/key-signing/CRL-signing extensions; a current
  directly issued non-CA server-auth certificate and matching unencrypted key;
  and a current full CRL whose issuer and signature match the CA. No delta or
  scoped CRLs. The server certificate cannot itself be revoked.
- Within an existing instance the CA is immutable, CRL time cannot regress, and
  previously revoked serials must remain revoked. Renew full CRLs retaining all
  revocations. CA rollover needs a new instance UUID in this version.

## Status and errors

```json
{
  "id": "e840be2d-e0bf-4ded-a5f8-0917d45bdc35",
  "desired_state": "running",
  "observed_state": "running",
  "accepted_revision": 3,
  "applied_revision": 3,
  "error": null,
  "restart_attempts": 0,
  "observed_at": "2026-12-07T12:00:00+00:00"
}
```

Observed states: `unknown`, `stopped`, `starting`, `running`, `stopping`, `failed`.
Before the first reconciliation, `observed_at` and `applied_revision` are null.
`observed_at` is the latest reconciliation time; an unreachable daemon means
unknown to the controller. An applied revision can refer to an older configuration
while a replacement starts or fails; inspect observed state too. `running` requires
OpenVPN's initialization-completed event and a living child process.

Errors use `{"error": "bounded generic explanation"}` where the application handles
them; standard HTTP errors may have plain-text bodies. Codes: 403 wrong client
SAN, 404 unknown instance/path, 409 revision/reservation/capacity conflict, 413 body
limit, 415 wrong content type, 422 invalid configuration/PKI, 500 internal/disk
failure, 503 busy, 504 deadline. Missing or untrusted client certificates fail the
TLS handshake before HTTP. Responses never include configuration or private keys.
No generic filesystem, shell, process execution or raw-directive endpoint exists.
