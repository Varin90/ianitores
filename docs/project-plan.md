# Ianitores project plan

Status: daemon, Apache/Django webapp, durable bundle delivery and basic/advanced
instance configurability implemented.
Real UI-to-daemon-to-OpenVPN traffic/recovery checks run on Docker Desktop Linux.
Python, Apache and Ubuntu 26.04 reflect user preferences.

Ianitores manages OpenVPN Community Edition server instances through a web
application and a small process supervisor. The priorities are understandable
code, few moving parts, dependable operation, and a narrow privileged interface.

## Recommended baseline

| Area | Recommendation |
| --- | --- |
| Daemon language | Python (user preference); implemented asyncio supervision and aiohttp API |
| Webapp language | Implemented Python/Django for one backend language and built-in auth/forms/migrations |
| Web UI | Implemented server-rendered HTML and plain CSS; no JavaScript required |
| Web server | Apache with mod_wsgi inside the webapp container, explicitly selected by the user |
| Application container bases | `ubuntu:26.04` for both webapp and daemon |
| OpenVPN runtime | Linux container with OpenVPN and the Python daemon |
| Small deployment | SQLite embedded in the webapp; two containers total |
| Larger deployment | Official MySQL image; three containers total |
| Control link | Private HTTPS JSON API with mutual TLS |
| Background work | A reconciliation loop within each application |

The webapp container runs the dedicated webserver and application together.
No frontend build chain, message broker, cache server, separate worker container,
or additional webserver container is required. Fewer dependencies help
reviewability, but do not replace authentication, validation, or testing.

The [technology comparison](technology-options.md) records earlier options and the
Python/Django implementation choice. The [webapp guide](webapp.md) covers setup,
generated files and verification. The [architecture](architecture.md)
defines responsibilities and security boundaries. The [deployment plan](deployment.md)
explains the Compose scaffold and its current limitations.

## Webapp visual design direction

The user selected [design_example.png](design_example.png) as visual inspiration.
The [Ianitores screen mockup](webapp-design.svg), also [exported as PNG](webapp-design.png), adapts its dark background,
rounded navigation rail, summary pills, raised panels and restrained lime accents
to VPN operations. The mockup is a static design proposal with sample data, not
an implemented UI or evidence of live metrics/bundle delivery.
The top-left brand mark is a simple pale-lime Roman doorway with a ghostlike
silhouette and subtle eyes, replacing the reference's cross symbol.

Use a system sans-serif font, charcoal page background (#101210), panels around
#242723, near-white main text, readable muted text (#a7afa4), and pale lime
(#e3f59a) for primary actions/selection. Green indicates healthy/running, amber
pending changes/expiry warnings, red errors, and gray stopped/unknown states;
always pair color with explicit text. Keep borders/subtle elevation, generous
spacing and rounded panels; prioritize legible settings/tables over decoration.

Use one consistent shell with a left navigation rail, labeled sections and visible
active selection: Overview, Instances, VPN users, Groups, Activity, Administration.
The header carries compact running-instance/user/group counts, pending changes,
contextual search and the signed-in account. Keep search scoped to the current
area initially. Counts/search/activity are database-backed webapp features,
not live daemon metrics. The implemented navigation wraps on smaller screens.

The Instances screen has state/pending-change filters and a Create instance
action, followed by an instance list and a selected-instance detail panel.
On narrow screens show the list first and open detail as its own page. Detail
tabs: Status, Configuration, Access, Certificates. Status shows desired versus
observed state, freshness, accepted/applied revisions, pending delivery and errors.
Configuration shows typed settings and generated bundle file names/metadata;
private keys are hidden. Access manages group grants; Certificates shows server
trust/CRL validity and device certificates. No map, ornamental gauges or invented
bandwidth/session graphs are required for initial VPN management.

The Overview summarizes health and outstanding actions. VPN users and Groups use
searchable lists and detail forms. Activity shows sanitized administrative and
delivery events. Administration holds management roles, daemon connectivity and
deployment settings. Separate management accounts from VPN identities in labels
and permissions. Restrict create/edit/start/stop actions by role and confirm
disruptive/destructive actions with their actual impact (including client
disconnection). Show successful application only after daemon confirmation.

Implementation remains server-rendered HTML with plain CSS and minimal JavaScript.
Use semantic links/forms, visible keyboard focus, accessible names for icons,
text status labels, sufficient contrast and keyboard-operable controls. Design
empty, loading, pending, disconnected and failure states explicitly; keep cached
observations visibly stale when the daemon is unreachable. The implementation uses
Python/Django and the user-selected Apache. The original mockup retains illustrative
running states; the functional UI shows recorded observations, accepted/applied revisions and
unknown state when synchronization fails.

## Initial product scope

- Create, edit, start, stop, restart, and retire OpenVPN instances.
- Display desired state separately from observed state, with errors and last contact.
- Configure an instance's UDP port, VPN subnet, DNS servers, approved routes,
  client limit, and OpenVPN keepalive settings through validated fields.
- Manage VPN users, groups, memberships, and group access to instances.
- Issue a separate client certificate/profile per device and instance; revoke it
  when the user is disabled or loses access.
- Provide local administrator login, operator/viewer permissions, and audit history.
- Support SQLite and MySQL with equivalent behavior and tested migrations.
- Recover supervised processes after crashes and container restarts.

The current deployment supports one webapp and up to eight active daemon
registrations. Standard Compose launches one daemon. Each daemon manages several
OpenVPN processes. Each process gets its
own configuration, management socket, tunnel interface, UDP port, and subnet.
Routed IPv4 TUN supports UDP/TCP and optional IPv6. The Compose scaffold reserves ten instance
ports; this is a deployment default, not an architectural maximum.

VPN identities and management-app accounts are separate. Group membership grants
access to an instance, not administrator permissions. A VPN user's access is the
union of their groups' instance grants. All users of an instance share its route
policy in the first version; groups are not a per-user network firewall.


TCP and IPv6 are implemented advanced options. Deployments must publish the selected
transport and provide required IPv6 forwarding/reachability.

## Repository structure

Created now:

```text
webapp/                         Implemented Apache/Django app and Ubuntu 26.04 image
daemon/                         Implemented Python OpenVPN supervisor and Ubuntu 26.04 image
docker/
  compose.yaml                  Default SQLite deployment scaffold
  compose.mysql.yaml            Optional MySQL override
docs/
  project-plan.md               Scope, layout, milestones
  technology-options.md         Research and recommendation
  architecture.md               State, API, data, security
  deployment.md                 Compose usage and implementation prerequisites
```

Current source layout:

```text
webapp/
  src/manage.py                 Django management commands
  src/ianitores/                Settings, URLs, WSGI, startup/bootstrap/health CLI
  src/control/
    models.py, migrations/      SQLite/MySQL schema and durable application state
    forms.py, services.py       Validation, mutation transactions, grants and revisions
    crypto.py, pki.py           Encryption, issuance, revocation lists and profiles
    bundles.py                  Generated files/manifest, encrypted database storage
    controller.py               Supervised snapshot delivery and boot-bound observations
    auth.py, views.py           Sessions, management roles and server-rendered routes
    templates/, static/         Approved visual design, plain CSS, SVG assets
  tests/                        Apache HTTPS and MySQL container acceptance scripts
  Dockerfile, .dockerignore
  docker/                       Apache/mod_wsgi config and CLI launcher
daemon/
  pyproject.toml                Package metadata and CLI entry point (implemented)
                               Image uses Ubuntu's Python dependency packages
  src/ianitores_daemon/
    __init__.py
    __main__.py                 Startup and healthcheck CLI
    api.py                      Versioned, authenticated control endpoints
    config.py                   Strict desired-state/environment validation
    pki.py                      Certificate, key and CRL validation
    supervisor.py               Process lifecycle, restart backoff, reconciliation
    openvpn.py                  Restricted grammar and temporary materialization
    bundles.py                  Complete bundle/manifest validation
    state.py                    Atomic private writes and durable accepted snapshots
    network.py                  Instance-scoped firewall and routing rules
  tests/                        Daemon unit and process-lifecycle tests
  Dockerfile, .dockerignore
docs/api/                       Implemented daemon v2 contract; retired v1 reference
docker_tests/                  Full Apache/controller/daemon/OpenVPN pipeline
webapp_tests/                   Webapp unit tests, test settings and container acceptance
daemon_tests/                   Daemon unit tests and container acceptance
```

Package the components independently and connect them through a documented JSON
contract. The Python daemon must not depend on webapp code or a database client.
Tests belong with their component; only cross-container scenarios need the root
test directory. Avoid a shared library until actual duplication justifies it.
Do not create layers that merely forward calls. Start with small packages and
explicit dependencies rather than a generic repository/framework abstraction.

## Implemented functionality

Authenticated v2 snapshots, database-owned bundles, retries/tombstones, boot/session
fencing, durable accepted daemon state, supervision, firewall/NAT and
PKI/grant/revocation workflows are implemented. Historical pipeline tests created
two VPNs through Apache forms, connected using generated profiles and exercised
allowed/denied IPv4/IPv6 traffic, retries, controller outage, offline restart,
revocation across restart, stop/retire persistence and graceful shutdown. Component
suites covered crash recovery, isolation, strict input, roles and both DB modes.

## Credential ownership

The [credential design](credential-bootstrap-plan.md) describes first-start
generation, encrypted DB credentials, multi-daemon enrollment and durable offline
state. IANITORES_MAIN_SECRET is webapp-only. Shared IANITORES_INIT_TOKEN bootstraps
an unprovisioned daemon, followed by a webapp-issued unique token and mTLS identity.
The daemon retains its identity and accepted VPN state in its writable container
layer. Ordinary restarts recover valid saved VPNs without management. Container
removal loses that local state. A confirmed management registration rejects shared
bootstrap even after the corresponding container is removed.

External browser/daemon TLS certificate/key path inputs and mounts are removed.
The deployment uses a single webapp and configured daemon on Linux Docker Engine.
Split-tunnel destinations require explicit allowlisting and firewall enforcement.
Host/router publication and ports outside the Compose range are operator controlled.

Losing or rolling back both database and daemon histories removes stale-restore
detection. [Explicit recovery rules](api/daemon-v2.md#restart-and-backup-recovery)
require later revocations/tombstones to be reconstructed or affected identities
to be retired before reconnection.

## Instance configuration

The [configuration reference](instance-configuration-plan.md) describes ten basic
fields and seventeen advanced fields. Native **Advanced Options** disclosure starts
collapsed, preserves values and opens for advanced validation errors. The fields
feed typed bundles, generated profiles and daemon policy.

**Allow Attached Network Routing** defaults off and covers every directly attached
network. Opt-in permits only explicitly allowlisted destinations. VPN client pools
cannot overlap attached networks or other instance pools. The control API remains
protected. Disabling attached access with incompatible saved destinations commits
blocked intent and stops the affected VPN until the destinations are corrected.
The policy persists across offline restart. External endpoints, network attachment
and host/router port forwarding remain deployment controlled.
