# Daemon management

One webapp manages up to eight active daemon registrations. Administrators use
**Daemons** to view approved HTTPS origins, stable UUIDs, enrollment state, last
contact, sequence, revocation generation and shutdown status. A fresh database has
a default registration using `IANITORES_DAEMON_URL`; review or correct it before
enrollment. Additional registrations require an administrator and CSRF-protected POST.

## Enrollment and destinations

For each daemon, configure its registration UUID, the shared INIT_TOKEN, and the
reachable management HTTPS origin/public trust shown on the Daemons page. Secrets
are never displayed there. Each daemon saves its own random peer token and issued
server credentials in its container writable layer. Saved ownership supersedes ENV.

The management host must reach each approved daemon API origin. Outbound enrollment
alone does not provide a reverse connection through NAT; provide private routing or
an explicitly approved reachable endpoint. The daemon API requires mTLS and the
daemon's unique bearer token. No redirects or host proxies are used.

`IANITORES_CONTROL_ALLOWED_NETWORKS` is a comma-separated destination CIDR list,
default `10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7`.
`IANITORES_CONTROL_ALLOWED_PORTS` is a comma-separated port list, default `9443`.
Configure these on the webapp for other intended destinations. Loopback and public
addresses require explicit network approval. Link-local, multicast, unspecified,
IPv4-mapped IPv6 and recognized metadata endpoints are rejected regardless of approval.
Every DNS result must be allowed. The connection pins a validated address while
preserving the approved hostname for TLS/SNI, avoiding a second DNS lookup.

Unique-token confirmation verifies the requested boot over mTLS at the approved
endpoint before enabling delivery. On a boot change the previous verified address
is also checked; a different live boot there prevents confirmation. An unreachable
endpoint cannot confirm enrollment. A normal restart retaining its unique identity
can confirm a new boot; bootstrap cannot replace an existing confirmed identity.
These checks do not fence a partitioned host with copied credentials.

## Instance assignment

Select a daemon when creating an instance. A single active registration is selected
automatically; with multiple registrations the choice is required. Assignment is
fixed after creation, including for stopped instances. Retire and recreate an
instance with new profiles to use another host. There are no live moves or
automatic failover.

Each daemon has independent sequences, confirmed boots, observations, delivery
errors and complete snapshots containing only its assigned instances/tombstones.
Port, interface and VPN pool reservations, sixteen active instances and the 256
permanent identity limit apply per daemon. Different hosts may reuse these local
resources. Operators must still allocate nonoverlapping networks when their wider
network topology requires it; local checks cannot design cross-host routing.

One supervised controller maintains at most one task per daemon. Eight delivery
workers and two separate revocation workers bound concurrent work. Revocation
retries rotate without delaying active deliveries. Failure observations affect only
the corresponding daemon's instances.

## Revoke and replace

Revoke disables enrollment, normal delivery, instance starts and new profiles for
that registration. Management retains the registration, bundles and security
history, records stopped intent, and requests authenticated remote shutdown.
The daemon persists an owner-bound terminal revocation generation, stops all VPNs,
then acknowledges. It rejects ordinary control requests and never restores VPNs
after a subsequent restart. The revocation request itself is idempotent.

An unreachable daemon may keep serving locally valid VPNs. The UI shows shutdown
as unconfirmed until an acknowledgment arrives. Unreachability is not fencing.
For replacement/recovery:

1. Revoke the old registration.
2. Obtain confirmed remote shutdown, or physically stop/isolate the old daemon and
   explicitly declare external fencing in the replacement form.
3. Retire its old instances. Their UUIDs, revocations and tombstones remain assigned
   to the old registration.
4. Use **Replace / recover** to approve the new origin and create a fresh daemon
   UUID. Provision a fresh container using that UUID and management trust.
5. Recreate required instances on the replacement and issue new client profiles.

Replacement at a different origin also covers an explicit owner/address change.
It does not transfer old local state or relax bootstrap restrictions. Container
recreation loses local identity/history and therefore follows this same workflow.
Successful replacement preserves the predecessor link and rejects the old identity.
Replacing the same origin through ordinary registration is rejected.

The schema upgrade assigns existing instances and tombstones to the existing
registration and transfers the singleton sequence/contact state without changing
credentials, revisions or recorded history.

## Correcting initial inputs

An administrator may correct name/origin only before any credentials are issued.
Issued/provisioned registrations remain pinned and require explicit replacement.
For a daemon with only an unprovisioned `attempt.json`, run
`ianitores-daemon reset-unprovisioned` inside its container with corrected
`IANITORES_DAEMON_ID`, `IANITORES_WEBAPP_URL` and `IANITORES_WEBAPP_CA_B64` inputs
provided to that command. It writes the corrected attempt atomically; the retry
loop rereads it. The command refuses saved identity, snapshots, revocation state,
unexpected files and concurrent enrollment. Retry it between enrollment requests
if the bootstrap lock is busy. It never deletes credentials or committed state.
If management already issued a pending response, revoke/replace that registration
and use the new UUID; changing its enrollment attempt cannot reuse the issued pair.

Certificates currently have bounded 90-day validity; initial trust generation 1
is issued with enrollment, saved locally and verified in boot/status reports.
Revocation generations are
terminal per registration. Automatic renewal and staged trust/token rotation are
tracked separately in [the implementation register](TO_IMPLEMENT.md).
