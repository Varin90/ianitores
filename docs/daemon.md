# Python daemon service

Implemented on Ubuntu 26.04: one Python asyncio/aiohttp service supervises
foreground OpenVPN children. The Apache/Django webapp generates complete bundles
and stores persistent application state in SQLite or MySQL. The daemon accepts
atomic snapshots over private mutual TLS, validates them, and keeps instance
intent in a private durable snapshot, with process files in temporary storage. See the
[API v2 contract](api/daemon-v2.md) and [webapp guide](webapp.md).

## Build and start

From the repository root in PowerShell:

```powershell
docker compose -f dockers/compose.yaml build
```

Supply MAIN_SECRET to the webapp and shared INIT_TOKEN to both components. Start
management, register the daemon in Administration, then configure its ID and verified
webapp HTTPS trust before first start. Enrollment issues the daemon's unique token
and TLS pair; no operator-supplied certificate/key files are needed. See
[deployment](deployment.md) for the full first-enrollment sequence.

```powershell
# Start both after provisioning and bootstrap.
docker compose -f dockers/compose.yaml up -d webapp openvpn
docker compose -f dockers/compose.yaml ps
docker compose -f dockers/compose.yaml logs openvpn
```

An unprovisioned daemon requires management for enrollment and first delivery.
A provisioned daemon restores valid saved VPN intent without management.
The API is private to the Compose control network at https://openvpn:9443.
UDP/TCP 1194-1203 is published by standard Compose; the API has no published host port.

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

Enrollment and snapshots persist at /var/lib/ianitores-daemon in the container
writable layer; no daemon data volume is used. Pairing disables bootstrap reuse. A runtime
lock prevents two supervisors sharing working files. Startup removes stale
instance working files and generates a new boot UUID. A bounded full snapshot
must pass filename/hash, exact directive grammar, policy, reservations and PKI
validation before atomic acceptance. v1 endpoints are removed. A 202 ACK means
durably accepted, not yet applied. The controller tracks both
accepted/applied revisions against the boot ID and retries database-owned work.
See the [session and restore rules](api/daemon-v2.md#restart-and-backup-recovery).

Reconciliation runs every half second between bounded operations. It starts
only desired-running instances, waits up to 20 seconds for initialization, and
retries crashes with 2-60s exponential backoff. Unchanged snapshots/revisions do
not restart children; changed configuration, PKI or restart ID restarts only the
affected instance. CRL replacement therefore disconnects its existing clients.
Stop stays stopped. Retire removes runtime files and retains an in-memory
tombstone in its durable snapshot; management also retains it for delivery.
No automatic rollback, targeted session disconnection or tombstone GC exists.

Trust is checked every reconciliation. Expired/invalid CA, server certificate or
CRL stops the affected instance. Structurally signed expired bundles may be
accepted without starting them, allowing security updates for other instances.
A controller/database outage leaves already-running VPNs operating while trust
remains current. Restart restores valid last accepted intent while management is
unavailable; stopped/deleted/revoked intent and monotonic history remain enforced.
Corrupt or missing committed state requires explicit recovery, never fresh bootstrap.
Control certificates load at startup; rotate them with an intentional restart.
Automatic server-certificate/CRL renewal and control-CRL reload remain future work.

## Privileged boundary

The daemon receives no VPN CA signing key, database credentials or Docker socket.
Only approved bundle files (five base files plus optional DH/tls-auth material) are
written, mode 0600, under root-only runtime
directories. OpenVPN executes the supplied server.conf with the bundle directory
as cwd; validation admits only the exact restricted grammar. No archives, scripts,
plugins, arbitrary paths/config imports, shell commands, compression, DCO or
full-tunnel/IPv6 service are supported. Management stays on private Unix sockets.

Run root inside the container with only NET_ADMIN, TUN access, required forwarding,
a writable container layer and no-new-privileges. OpenVPN children currently retain root and
that capability; privilege dropping is future work. Docker init forwards signals
and reaps children. Shutdown stops/reaps children, removes firewall rules and
deletes instance working files. Raw OpenVPN output is drained with bounded memory
and discarded; service logs contain only generic events, sequences and IDs.

Firewall setup precedes process launch: deny tunnel-to-container input, default
deny forwarding, permit approved destination CIDRs with valid VPN source subnet,
NAT approved traffic and allow established returns. Deny IPv6 tunnel traffic.
Container-connected destinations require the default-off Allow Attached Network
Routing checkbox; VPN client pools may never overlap attached/other VPN networks.
IPv6 has equivalent forwarding/NAT policy when enabled. Inter-client traffic is
allowed only by its explicit option; local daemon input remains denied. Rules are
removed after stop without changing other instances. Host/LAN overlaps outside
the container require operator validation. The root-only Unix health socket
checks supervisor progress independently of instance/controller health.

The form keeps ten basic fields visible and 17 advanced settings inside a native
collapsed disclosure. UDP/TCP, optional IPv6, cipher/hash/DH, MTU settings, DNS,
device limits and routing policies are described in the
[configuration target](instance-configuration-plan.md). Device caps use a private
management socket and certificate-to-user map; loss of admission stops that VPN.
Debug counters are exposed without raw OpenVPN output. Disabling attached routing
with conflicting routes commits blocked intent and stops the VPN until corrected.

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
