# Python daemon service

Implemented on Ubuntu 26.04: one Python asyncio/aiohttp service supervises
foreground OpenVPN children. The Apache/Django webapp generates complete bundles
and stores persistent application state in SQLite or MySQL. The daemon accepts
atomic snapshots over private mutual TLS, validates them, and keeps instance
state only in memory and restricted temporary storage. See the
[API v2 contract](api/daemon-v2.md) and [webapp guide](webapp.md).

## Build and start

From the repository root in PowerShell:

```powershell
docker compose -f dockers/compose.yaml build
```

Provision these deployment files under ignored `agents_files/runtime/secrets/`:

| File | Requirement |
| --- | --- |
| control-ca.crt | Dedicated control CA certificate |
| daemon-server.crt / daemon-server.key | Current server-auth certificate/key, DNS SAN openvpn |
| webapp-client.crt / webapp-client.key | Current client-auth certificate/key, DNS SAN ianitores-webapp; mounted only into webapp |

Use the operator's PKI; keep its CA signing key outside running containers.
No default certificates/credentials are shipped. Ensure the webapp UID 10001 can
read its assigned client key. Browser TLS and the DB encryption key are separate;
[webapp setup](webapp.md) describes their provisioning and administrator bootstrap.

```powershell
# Start both after provisioning and bootstrap.
docker compose -f dockers/compose.yaml up -d webapp openvpn
docker compose -f dockers/compose.yaml ps
docker compose -f dockers/compose.yaml logs openvpn
```

Starting openvpn alone requires only its own secrets; it waits empty for delivery.
The API is private to the Compose control network at https://openvpn:9443.
UDP 1194-1203 is published for VPN clients; no host API port is published.

## Configuration and lifecycle

| Variable | Default/requirement |
| --- | --- |
| IANITORES_INIT_TOKEN | Shared bootstrap token, only used before provisioning |
| IANITORES_DAEMON_ID | ID registered in Administration |
| IANITORES_WEBAPP_URL | Verified enrollment HTTPS origin |
| IANITORES_WEBAPP_CA_B64 | Public webapp CA, omitted for system-trusted HTTPS |
| IANITORES_LISTEN | :9443, IPv4 host and port |
| IANITORES_RUNTIME_DIR | /run/ianitores, private writable tmpfs; supplied configurations use this path |
| IANITORES_ALLOWED_UDP_PORTS | 1194-1203, inclusive range |

The enrollment identity persists at /var/lib/ianitores-daemon in the container writable layer; no daemon data volume is used. Pairing disables bootstrap token reuse. Configuration snapshots are still temporary; offline VPN restart remains pending. A runtime
lock prevents two supervisors sharing working files. Startup removes stale
instance working files and generates a new boot UUID. A bounded full snapshot
must pass filename/hash, exact directive grammar, policy, reservations and PKI
validation before atomic acceptance. v1 endpoints are removed. A 202 ACK means
accepted during this boot, not applied or persisted. The controller tracks both
accepted/applied revisions against the boot ID and retries database-owned work.
See the [session and restore rules](api/daemon-v2.md#restart-and-backup-recovery).

Reconciliation runs every half second between bounded operations. It starts
only desired-running instances, waits up to 20 seconds for initialization, and
retries crashes with 2-60s exponential backoff. Unchanged snapshots/revisions do
not restart children; changed configuration, PKI or restart ID restarts only the
affected instance. CRL replacement therefore disconnects its existing clients.
Stop stays stopped. Retire removes runtime files and retains an in-memory
tombstone; the database retains the durable tombstone and includes it on resync.
No automatic rollback, targeted session disconnection or tombstone GC exists.

Trust is checked every reconciliation. Expired/invalid CA, server certificate or
CRL stops the affected instance. Structurally signed expired bundles may be
accepted without starting them, allowing security updates for other instances.
A controller/database outage leaves already-running VPNs operating while trust
remains current. After a daemon restart no VPN can recover until DB redelivery.
Control certificates load at startup; rotate them with an intentional restart.
Automatic server-certificate/CRL renewal and control-CRL reload remain future work.

## Privileged boundary

The daemon receives no VPN CA signing key, database credentials or Docker socket.
Only five approved bundle files are written, mode 0600, under root-only runtime
directories. OpenVPN executes the supplied server.conf with the bundle directory
as cwd; validation admits only the exact restricted grammar. No archives, scripts,
plugins, arbitrary paths/config imports, shell commands, compression, DCO or
full-tunnel/IPv6 service are supported. Management stays on private Unix sockets.

Run root inside the container with only NET_ADMIN, TUN access, IPv4 forwarding,
read-only root and no-new-privileges. OpenVPN children currently retain root and
that capability; privilege dropping is future work. Docker init forwards signals
and reaps children. Shutdown stops/reaps children, removes firewall rules and
deletes instance working files. Raw OpenVPN output is drained with bounded memory
and discarded; service logs contain only generic events, sequences and IDs.

Firewall setup precedes process launch: deny tunnel-to-container input, default
deny forwarding, permit approved destination CIDRs with valid VPN source subnet,
NAT approved traffic and allow established returns. Deny IPv6 tunnel traffic.
Container-connected networks and other VPN subnets cannot be approved. Rules are
removed after stop without changing other instances. Host/LAN overlaps outside
the container require operator validation. The root-only Unix health socket
checks supervisor progress independently of instance/controller health.

## Verification

Build the development images, then use the existing host Python and Docker:

```powershell
$daemonTests = (Resolve-Path daemon/tests).Path
docker run --rm --entrypoint python3 --mount "type=bind,source=$daemonTests,target=/tests,readonly" ianitores-daemon:development -m unittest discover -s /tests -v

docker run --rm --read-only --cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges:true --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 --tmpfs /tmp:mode=1777 --tmpfs /run/ianitores:mode=0700 --entrypoint python3 -e IANITORES_TEST_OPENVPN=1 --mount "type=bind,source=$daemonTests,target=/tests,readonly" ianitores-daemon:development -m unittest discover -s /tests -v

python daemon/tests/container_smoke.py
python dockers/tests/pipeline_smoke.py
```

The component suite covers malformed bundles/directives/paths/hashes, atomic
rejection, stale sessions/revisions, retries, reservations, tombstones, PKI
regression/expiry, real mutual TLS, crash recovery, handshake/revocation,
redelivery and two-instance independent stop/cleanup. The daemon smoke test
checks actual allowed/denied traffic and control/Docker-network isolation.

The pipeline test uses real Apache HTTPS forms, the webapp's controller and
mutual TLS, two OpenVPN instances, generated client profiles and an HTTP target.
It checks application observations, retry stability, controller outage, empty
boot/database resync, revocation after resync, stop/retire persistence and no
persistent daemon instance mounts. Tests generate disposable secrets in isolated
volumes, publish no ports, and remove their resources in finally. Tested on
Docker Desktop's Linux Engine; standalone Linux-host, restore, long-load and
release security acceptance remain outstanding.
