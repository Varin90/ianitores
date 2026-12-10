# Ianitores project plan

Status: daemon, Apache/Django webapp, durable bundle delivery and basic/advanced
instance configurability implemented.
Real UI-to-daemon-to-OpenVPN traffic/recovery checks run on Docker Desktop Linux.
Python, Apache and Ubuntu 26.04 reflect user preferences. Full milestone/release
acceptance (including restore and standalone Linux) remains open.

Ianitores will manage OpenVPN Community Edition server instances through a web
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

The proposed first deployment supports one webapp and one daemon container on one
Linux Docker host. The daemon manages several OpenVPN processes. Each gets its
own configuration, management socket, tunnel interface, UDP port, and subnet.
Start with routed IPv4 TUN and UDP. The Compose scaffold reserves ten instance
ports; this is a deployment default, not an architectural maximum.

VPN identities and management-app accounts are separate. Group membership grants
access to an instance, not administrator permissions. A VPN user's access is the
union of their groups' instance grants. All users of an instance share its route
policy in the first version; groups are not a per-user network firewall.

Multi-host scheduling, high availability, TAP bridging,
SSO/MFA integrations, self-service enrollment, arbitrary OpenVPN configuration
imports, plugins, and per-group traffic policies can follow a usable first release.
TCP and IPv6 are implemented advanced options. Deployments must publish the selected
transport and provide required IPv6 forwarding/reachability.

## Repository structure

Created now:

```text
webapp/                         Implemented Apache/Django app and Ubuntu 26.04 image
daemon/                         Implemented Python OpenVPN supervisor and Ubuntu 26.04 image
dockers/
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
    tests.py                    Database/workflow/security/config inspection tests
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
dockers/tests/                  Full Apache/controller/daemon/OpenVPN pipeline
webapp/tests/ and daemon/tests/  Component container acceptance scenarios
```

Package the components independently and connect them through a documented JSON
contract. The Python daemon must not depend on webapp code or a database client.
Tests belong with their component; only cross-container scenarios need the root
test directory. Avoid a shared library until actual duplication justifies it.
Do not create layers that merely forward calls. Start with small packages and
explicit dependencies rather than a generic repository/framework abstraction.

## Milestones and completion criteria

| Milestone | Work | Evidence required to finish |
| --- | --- | --- |
| M0: plan and scaffold | Component folders, Compose design, sourced technology comparison | This planning deliverable; Compose configurations parse |
| M1: foundations and contract | Confirm webapp language and Nginx/Apache choice; pin runtimes/images/dependencies; Python daemon package and application skeletons; Dockerfiles and webserver lifecycle; TLS provisioning/bootstrap command; API schema; DB adapters/migrations; admin login/session/RBAC; healthchecks | Both database modes start on Linux; migrations run; login and permissions work; missing/incorrect TLS identities are rejected; either webserver or webapp failure shuts down its companion cleanly |
| M2: one working VPN instance | Typed configuration; foreground child process supervision; Unix management socket; firewall/NAT; start/stop; restart backoff; database-owned desired state and temporary daemon files | A real client connects and reaches only allowed destinations; forced OpenVPN failure recovers; stop stays stopped; container shutdown leaves no orphan processes |
| M3: web-to-daemon lifecycle | Instance CRUD, settings validation, revisioned API, pending change delivery, status display, restart requests, multiple instances | UI creates and controls two isolated instances; retries are idempotent; stale updates and overlapping ports/subnets are rejected; one instance's failure does not stop another |
| M4: VPN users, groups, and PKI | Membership/grant rules; per-instance CA and device certificates; profile download; CRL distribution; session disconnection; audit events | Authorized device connects; wrong-instance/revoked/disabled credentials fail; removing the final grant revokes and disconnects affected devices; pending revocations remain visible until applied |
| M5: reliability and data operations | Failed-change rollback; network/DB outages; backup/restore; SQLite-to-MySQL transfer; certificate/CRL and control-certificate rotation; resource/log limits | Crash/retry/restore scenarios pass; no stale configuration or revoked access is silently restored; both database suites pass; VPNs survive a webapp outage while local trust material remains valid |
| M6: first release | Review exposed surfaces and dependencies; reproducible image builds; operator documentation; upgrade/rollback procedure | Clean Linux-host install, both DB modes, backup restore, upgrade, and real VPN acceptance suite succeed |

Dependencies: M1 precedes M2 and M3; M2 and M3 precede M4; M5 exercises the full
system. M2 uses disposable test PKI; application-managed issuance arrives in M4.
M6 is the first deployment-ready release. Early milestones are development
builds, not an invitation to expose an unfinished management service publicly.
Do not assign calendar estimates before the first Linux networking spike in M2.

Implemented progress: authenticated v2 snapshots, database-owned bundles and
retries/tombstones, boot/session fencing, durable accepted daemon state, supervision,
firewall/NAT and PKI/grant/revocation workflows. Real pipeline tests create two
VPNs through Apache forms, connect with generated client profiles, check allowed
and denied IPv4/IPv6 traffic, stable retries, controller outage, offline restart,
revocation across offline restart, stop/retire persistence and graceful shutdown. Component
suites also cover crash recovery, isolation, strict input, roles and both DB modes.

This completes substantial M1-M4 functionality and selected M5 outage/recovery
checks. M1 release pins, M4 exhaustive wrong-instance/disabled
client acceptance, M5 automatic certificate renewal/rollback/restore/transfer/load,
and M6 standalone Linux-host/release review remain outstanding. Losing/rolling back
both DB and daemon histories loses stale-restore detection;
[explicit recovery rules](api/daemon-v2.md#restart-and-backup-recovery) apply.

## Decisions to validate during implementation

Credential stages: [database-owned credentials and daemon enrollment](credential-bootstrap-plan.md).
First-start generation, encrypted DB credentials, single-daemon enrollment and
durable offline state are implemented. The design
uses webapp-only IANITORES_MAIN_SECRET and shared IANITORES_INIT_TOKEN bootstrap,
followed by webapp-issued unique daemon peer tokens and accepted VPN state in the
daemon container's writable filesystem. Ordinary restarts retain ownership and
recover valid saved VPNs without management; INIT_TOKEN is usable only before
provisioning. Container removal/recreation loses that state and requires approved
replacement/initial provisioning. This replaces the earlier tmpfs-only proposal.
External browser/daemon TLS pair ENV options/mounts are removed. Multi-daemon
assignment, credential lifecycle and approved replacement workflows remain pending.

The plan assumes a Linux Docker Engine target and local administrator accounts.
Windows can host development tools, but Linux networking is the acceptance target.
Confirm client versions, target CPU architectures, subnet allocation, split-tunnel
versus full-tunnel needs, and expected instance/device counts before finalizing M2.

Prefer split tunnel with explicitly configured destinations. Network routes are
not access controls: enforce allowed destinations in the daemon's firewall.
Full-tunnel internet egress can be an explicit instance setting after NAT and
control-network isolation are verified. Ports outside the published range require
an operator Compose change, not a daemon Docker API integration.

### Implemented: basic and advanced instance configurability

Implement the [instance configuration target](instance-configuration-plan.md).
Keep the ten current editable instance fields as basic options. Place new,
non-overlapping settings behind an **Advanced Options** button, collapsed by
default. Existing subnet/DNS/client-limit/keepalive controls stay basic; preserve
advanced values while hidden and reveal advanced validation errors. The target
excludes WireGuard/authenticator controls and the WireGuard-specific Hide OpenVPN
Option. Restrict Routing is already covered by mandatory allowlist enforcement.
The target includes **Allow Attached Network Routing** as an advanced checkbox,
default off. Persist/deliver/enforce each setting through the complete pipeline;
these controls are implemented through the form, bundles, profiles and daemon.

Open follow-up:

- [ ] Add [field-to-configuration propagation checks](instance-configuration-plan.md#open-task-field-to-configuration-propagation-checks)
  for all Basic and Advanced controls: one entered value per field and both checkbox
  states must appear correctly in their intended daemon configuration/policy,
  client profile or management metadata. This is a focused delivery check; an
  exhaustive runtime/algorithm/platform test matrix is not part of this task.

### Planned: Allow Attached Network Routing

Implemented, clarified 2026-12-08. Preserve the current default blocking
of allowed destinations overlapping any directly attached daemon/container network.
This applies to all such networks, not only management and database services.

Add a per-instance checkbox, **Allow Attached Network Routing**, unchecked by
default. With it unchecked or absent, retain the current attached-network
destination rejection. With it checked, allow explicitly approved destinations on
attached networks, including other containers and reachable management/database
services. Enabling it does not automatically allow every attached destination:
the instance's route allowlist and firewall remain authoritative. Always reject a
VPN client subnet overlapping an attached network or another VPN instance,
regardless of the checkbox. Service authentication and protection of the daemon's
private control API remain in force.

Persist this policy in the database, deliver it in the revisioned bundle and enforce
it in the daemon firewall. Include it in durable daemon state so management
outages and daemon restarts do not change the selected protection. Discover attached
networks from the daemon's actual interfaces/routes and handle network changes
safely. This replaces the earlier management/database-specific checkbox proposal;
no separate service-specific toggle is requested.

Deployment addresses remain operator controlled. VPN clients normally use an
external endpoint with router/host ports forwarded to the daemon container; do not
use private Docker addresses as the default client endpoint. The checkbox changes
VPN access policy only: it does not publish ports, attach Docker networks, create
forwarding rules on the host/router, or alter independent external access to the
management webapp. Existing network connectivity is still required.

Acceptance for the M3/M5 follow-up: unchecked/missing setting preserves rejection
of attached-network destinations for application, management and database containers,
including overlapping broader CIDRs. Checked setting permits real VPN traffic to
explicitly allowed containers on an attached network, while other destinations
remain denied. Define a safe edit flow so unchecking cannot leave previously
enabled attached-network access active, including existing sessions; report any
conflicting saved destinations clearly.
Verify unchanged control API authentication/isolation, client-subnet overlap
rejection with both checkbox states, both database backends, offline policy
persistence and external endpoint/port-forwarding cases. Show a safe, specific
delivery error in the UI when a policy is rejected instead of leaving only a
generic synchronization failure.

Keep recommended choices revisable until M1; record any change and its rationale
in the affected project document. Continue with the remaining milestone acceptance
work; actual UI-to-VPN connectivity is now implemented and tested.
