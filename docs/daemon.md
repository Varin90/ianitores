# Python daemon service

The daemon image is implemented on Ubuntu 26.04. It runs one Python asyncio
service and multiple foreground OpenVPN children, with no database or Docker
socket access. The [Apache/Django webapp](webapp.md) now generates database-backed
bundles, with daemon delivery/testing deferred. See the [API contract](api/daemon-v1.md)
for accepted configuration, certificate requirements and status semantics.

## Future implementation targets: database-owned instance bundles

User-selected direction, partially implemented on the webapp side. The webapp
generates encrypted, database-backed instance bundles; its delivery and the daemon
receiver/temporary-storage migration remain deferred. The sections below document the
current daemon, which still renders configurations and keeps persistent snapshots.
The following work replaces those responsibilities; the existing v1 API remains
unchanged until an explicit implementation task updates it.

- The webapp generates each instance's complete OpenVPN configuration and required
  files. It stores all persistent application data in SQLite or MySQL: settings,
  generated bundles, PKI material, revisions, desired states, delivery records,
  deletion tombstones and recorded observations. Private material must be encrypted
  in the database; the daemon receives no CA signing key.
- The webapp pushes a complete versioned bundle over the private mTLS API. Define
  a manifest with instance identity, revision, desired state, approved filenames,
  file sizes/hashes and network policy. The daemon must validate supported
  directives, safe file references, policy consistency and PKI before applying it.
  Generation in the webapp must not introduce arbitrary file writes, raw scripts,
  plugins or unchecked executable directives at this privileged boundary.
- The daemon keeps accepted bundles, revision checks and process state in memory,
  with working configuration, keys and sockets only in restricted temporary
  storage. Remove persistent desired.json snapshots and the daemon_data volume
  after migration; retain supervision, expiry enforcement and firewall/NAT.
- Introduce a daemon boot/session identity. The controller detects a new session,
  resends authoritative desired instances from the database, and tracks accepted
  versus applied revisions within that session. An acceptance response must not
  imply daemon durability across restarts. Keep durable retries, restart intent,
  tombstones and revocation history in the database. Establish a resynchronization
  boundary so delayed requests from an earlier session cannot recreate deleted
  instances or restore stale revocations.
- A daemon/container restart starts with no instances and waits for controller
  delivery. Already-running VPNs may continue through a controller/database outage
  while runtime trust remains valid; a restarted daemon cannot recover VPN service
  until the controller/database is available. Define database restore handling so
  a stale backup cannot silently reinstate revoked access.
- Keep database credentials, encryption-key bootstrap and control-TLS provisioning
  as explicitly documented deployment prerequisites. The daemon remains a
  non-client of the database; it never retrieves authoritative state directly.

Acceptance targets: recreate a daemon with empty temporary storage from the
database alone; deliver two webapp-generated bundles; reject traversal/unsupported
directives and manifest/policy mismatches; retry without duplicate processes;
reject stale-session updates; preserve deletion/revocation during resynchronization;
prove controller-outage behavior; and verify no instance secrets or snapshots
remain on daemon persistent storage. Update the API contract, Compose mounts,
health/status semantics, deployment docs and tests together during implementation.

## Build and start

From the repository root in PowerShell:

```powershell
docker compose -f dockers/compose.yaml build openvpn
```

Supply these control secrets in the ignored `agents_files/runtime/secrets/`
directory before starting the service:

| File | Requirement |
| --- | --- |
| `control-ca.crt` | Dedicated control CA certificate, trusted for TLS client authentication |
| `daemon-server.crt` | Current server-auth certificate, DNS SAN `openvpn`, signed by control CA |
| `daemon-server.key` | Corresponding unencrypted PEM key |
| `webapp-client.crt`, `webapp-client.key` | Client-auth certificate/key with DNS SAN `ianitores-webapp`; used by the controller, not mounted into daemon |

Issue these through the operator's PKI; no default certificates or credentials
are shipped. Keep the CA signing key outside running containers. This component
does not implement PKI issuance or the future webapp bootstrap. Tests generate
disposable authorities inside isolated test containers/temporary directories.

```powershell
docker compose -f dockers/compose.yaml up -d --no-deps openvpn
docker compose -f dockers/compose.yaml ps openvpn
docker compose -f dockers/compose.yaml logs openvpn
docker compose -f dockers/compose.yaml stop openvpn
```

Starting only `openvpn` does not require the webapp or its secrets.
No VPN starts until an authenticated controller sends a running desired document.
The API is private to the Compose control network; UDP 1194–1203 is published.
A controller on that network calls `https://openvpn:9443`, verifying the control
CA and presenting its client certificate. No host API mapping is needed.

The image installs Python, aiohttp, cryptography, OpenVPN, iproute2 and iptables
from Ubuntu's package repositories; it does not install pip or a second Python
dependency tree. `pyproject.toml` provides package metadata for other development
environments. OS packages track Ubuntu security updates at build time rather than
being frozen in a separate Python lockfile. Release digest/package snapshots remain
future work. The verified build used Python 3.14.4, aiohttp 3.13.3,
cryptography 46.0.5 and OpenVPN 2.7.0. No host packages were installed.

## Configuration and operation

| Variable | Default/requirement |
| --- | --- |
| `IANITORES_LISTEN` | `:9443`; IPv4 host and port |
| `IANITORES_STATE_DIR` | `/var/lib/ianitores`; persistent, root-only |
| `IANITORES_RUNTIME_DIR` | `/run/ianitores`; private writable tmpfs |
| `IANITORES_TLS_CERT_FILE` | Required server certificate path |
| `IANITORES_TLS_KEY_FILE` | Required server key path |
| `IANITORES_CONTROL_CA_FILE` | Required control CA path |
| `IANITORES_CONTROL_CLIENT_ID` | `ianitores-webapp`; required client DNS SAN |
| `IANITORES_ALLOWED_UDP_PORTS` | `1194-1203`; inclusive single range |

Run as root inside the container with all capabilities dropped except NET_ADMIN,
TUN access, IPv4 forwarding, a read-only root filesystem and no-new-privileges.
OpenVPN children currently retain the same root identity and restricted capability
set; privilege dropping is deferred. Do not mount the Docker socket, host network,
or host filesystem. Docker init forwards signals and reaps orphan processes.

Desired state is saved in `desired.json` with file mode 0600, atomic rename, file
and directory fsync. A filesystem lock prevents two supervisors sharing the same
state directory. Disk-write ambiguity terminates supervision so a restart reloads
the durable snapshot. Corrupt structure/reservations prevent startup; expired
instance trust leaves that instance failed and allows authenticated renewal.
Protect volume backups: accepted snapshots and instance files contain private keys.
Do not manually edit snapshots or delete tombstones.

Reconciliation runs every half second between bounded operations. It starts only
desired-running instances, waits up to 20 seconds for OpenVPN initialization,
and retries failures with exponential backoff from 2 to 60 seconds. A new accepted
configuration or restart request restarts the affected process. A no-change
revision does not restart it. All existing clients of an instance disconnect on
a configuration/CRL replacement, ensuring revoked sessions cannot remain active.
There is no automatic rollback: a failing replacement stays failed and retries.
An identical retry never resets backoff or spawns a second child.

Trust material is checked each reconciliation; expired/missing/invalid CA, server
certificate or CRL stops the instance. Losing the controller leaves valid local
VPNs running. The daemon receives no VPN CA private key. Control certificates
are loaded at service startup; rotate them with an intentional container restart.
Control-CA CRL distribution/hot reload is not implemented.

Only typed UDP/IPv4 TUN options are rendered. DCO, scripts/plugins, compression,
raw configuration, full tunnel, IPv6 service, per-user rules and TLS-crypt key
management are not implemented. Per-instance root-only management sockets exist;
session enumeration/targeted management commands remain future work.

Firewall rules are installed before OpenVPN starts. They drop tunnel-to-container
input, default-deny forwarded tunnel traffic, allow only the configured destination
CIDRs with VPN-subnet source addresses, permit established return traffic, and NAT
approved destinations. IPv6 input/forwarding from/to tunnel interfaces is denied.
Container-connected networks and other instance subnets cannot be approved.
Rules are removed after the process stops; other instances' rules are preserved.
Host/LAN overlaps outside the container still need operator validation.

The healthcheck calls a root-only Unix HTTP socket; it checks the reconciliation
task and progress, without disabling TLS or requiring every VPN to be healthy.
Fatal supervision exits nonzero for Docker restart policy. SIGTERM stops/reaps
children, then cleans firewall rules. Logs contain IDs, revisions and generic
events; raw OpenVPN output is drained with bounded memory and discarded to avoid
leaking peer identities/private material. Detailed OpenVPN log retrieval is deferred.

## Verification

Build the image first, then run ordinary tests without networking capabilities:

```powershell
$daemonTests = (Resolve-Path daemon/tests).Path
docker run --rm --entrypoint python3 --mount "type=bind,source=$daemonTests,target=/tests,readonly" ianitores-daemon:development -m unittest discover -s /tests -v
```

Run real OpenVPN recovery/revocation tests with the deployment's restrictions:

```powershell
docker run --rm --read-only --cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges:true --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 --tmpfs /tmp:mode=1777 --tmpfs /run/ianitores:mode=0700 --entrypoint python3 -e IANITORES_TEST_OPENVPN=1 --mount "type=bind,source=$daemonTests,target=/tests,readonly" ianitores-daemon:development -m unittest discover -s /tests -p test_openvpn.py -v
```

Cross-container traffic and service acceptance, using existing host Python/Docker:

```powershell
python daemon/tests/container_smoke.py
```

The script creates temporary control/egress networks, a named volume, daemon, client and destination
containers. It publishes no ports and removes its resources in `finally`. It checks
real mTLS delivery, OpenVPN initialization, allowed HTTP traffic through the tunnel,
denied destination traffic, API/Docker-network isolation, local health and graceful
shutdown. This is verified on Docker Desktop's Linux Engine, not a separate Linux
production host or a release security audit. Full webapp/database integration and
multi-instance release acceptance remain outstanding.

Implementation references: [aiohttp server API](https://docs.aiohttp.org/en/stable/web_reference.html),
[cryptography X.509 API](https://cryptography.io/en/latest/x509/reference/),
and [OpenVPN manual](https://build.openvpn.net/man/openvpn-2.6/openvpn.8.html).
