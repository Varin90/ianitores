# Technology options

Research date: 2026-12-07. The recommendations are engineering judgments for this
project; documentation establishes capabilities, not a universal language ranking.
No application dependencies or host software were installed during this research.

Current implementation: Python for both components, Django for the webapp and
asyncio/aiohttp for the daemon. The user explicitly selected Apache; the webapp
uses Apache/mod_wsgi on Ubuntu 26.04. Django was chosen during implementation to
reuse established authentication, forms, migrations and SQLite/MySQL support
while keeping one backend language. Both images use Ubuntu-packaged dependencies.
The comparison below preserves earlier alternatives, not unresolved selections.
See [webapp operations](webapp.md) and [daemon operations](daemon.md).

## Language comparison

| Approach | Advantages here | Costs here | Assessment |
| --- | --- | --- | --- |
| Go webapp + Python daemon | Keeps the original small Go webapp proposal while using the preferred daemon language | Two backend languages and runtimes; web auth and migrations still need implementation | Provisional webapp proposal with the selected daemon language |
| Python/Django webapp + Python daemon | Django supplies auth, permissions, forms, ORM, migrations, and SQLite/MySQL support; Python can supervise subprocesses | Python runtime and production app server; framework knowledge and dependencies | Strong webapp option if one backend language is preferred throughout |
| Go for both components | Standard HTTP/TLS server, HTML templating, SQL interface, and process APIs; compiled deployment; one application language | Accounts, sessions, forms, permissions, and migration orchestration need deliberate implementation | Earlier recommendation; superseded by the user's Python daemon preference |
| PHP framework + PHP or Go daemon | Established server-rendered web ecosystem; PHP offers process-control facilities | CLI daemon lifecycle is less aligned with a conventional PHP web deployment; using Go adds a second backend language | Viable with existing PHP expertise, not the baseline |
| JavaScript/TypeScript throughout | Node supports HTTP and child processes; same language can serve browser and server | Need to choose web/auth/database tooling; TypeScript adds a build step; a rich frontend is unnecessary | Reasonable for an existing JS team, little benefit for this UI |
| Rust throughout | Compiled binaries and strong type/memory guarantees; mature HTTP libraries | More initial async/web/database integration work for this small management app | Consider only if team experience makes it simpler in practice |

Evidence: [Go HTTP/TLS](https://pkg.go.dev/net/http),
[Go process execution](https://pkg.go.dev/os/exec),
[Django authentication](https://docs.djangoproject.com/en/5.2/topics/auth/),
[Django database support](https://docs.djangoproject.com/en/6.0/ref/databases/),
[Python subprocesses](https://docs.python.org/3/library/asyncio-subprocess.html),
[PHP process control](https://www.php.net/manual/en/book.pcntl.php),
[Node subprocesses](https://nodejs.org/api/child_process.html), and
[Rust Axum](https://docs.rs/axum/latest/axum/).

Go is not automatically safer because it uses fewer packages. Django already
provides substantial web security behavior, including CSRF protection and template
escaping; rebuilding that behavior carelessly would erase Go's operational gains.
M1 therefore includes authentication and authorization tests before VPN control is
exposed. See [Django's security overview](https://docs.djangoproject.com/en/5.2/topics/security/).

## Provisional web implementation

If Go is chosen for the webapp, use `net/http` with explicit routes and timeouts,
`html/template`, ordinary HTML forms, and plain CSS. Go's HTML templates provide contextual
escaping; keep templates trusted and never mark user input as safe HTML.
[Template documentation](https://pkg.go.dev/html/template) describes the trust model.

Use JavaScript only for conveniences such as periodic status refresh. Avoid a
SPA, CSS preprocessor, CSS framework, or Node build pipeline initially. Nginx or
Apache runs inside the webapp container, handling browser TLS and static files,
and proxies application requests to a loopback-only listener. Nginx is the proposed
default; the exact server remains open. Overwrite forwarding headers at the proxy
and trust them only from that local proxy connection.
[Nginx proxy documentation](https://nginx.org/en/docs/http/ngx_http_proxy_module.html).

Use a currently supported Go release and pin its patch version during M1. The
current release history lists the Go 1.27 series; support lasts until two newer
major releases exist. Recheck before building rather than freezing a planning
document's patch number. [Go release policy](https://go.dev/doc/devel/release).

## Database implementation for the Go webapp option

Use `database/sql`, `go-sql-driver/mysql`, and `mattn/go-sqlite3`. Keep parameterized
queries behind a small store package; use separate SQL migration directories
because SQLite and MySQL DDL differ. Do not promise that selecting a new driver
makes every SQL statement portable.
[MySQL driver](https://github.com/go-sql-driver/mysql),
[SQLite driver](https://github.com/mattn/go-sqlite3), and
[Go SQL parameter guidance](https://go.dev/doc/database/sql-injection).

`mattn/go-sqlite3` requires CGO and a C compiler during builds. Put that toolchain
in the Docker build stage, using compatible Linux builder/runtime libraries;
do not require a Windows compiler installation. The web binary is not promised
to be fully static. The Python daemon does not use either database driver.
A pure-Go SQLite driver is an alternative if cross-compiling becomes important; reassess its
dependencies and maintenance before changing the baseline.

SQLite is suitable for a small, single-webapp installation with persistent local
storage. Enable foreign keys for every connection, use short transactions and
bounded busy waits, and test WAL mode with the selected SQLite build. WAL supports
reader/writer concurrency but still has one writer and requires shared local
storage semantics. Do not put its files on a network share or scale the webapp
to multiple replicas in this first design.
[SQLite use cases](https://www.sqlite.org/whentouse.html),
[WAL constraints](https://www.sqlite.org/wal.html).

Use the official MySQL image rather than maintaining a database Dockerfile.
The scaffold uses the supported `8.4` line as a development baseline; it does not
claim this is the newest LTS. Select a tested patch and image digest for release.
The image supports password files and only initializes users/databases on an
empty data volume. [Official image documentation](https://github.com/docker-library/docs/blob/master/mysql/README.md).

## Python daemon implementation

Use a supported CPython release, standard `asyncio`, and a small explicit
supervisor. Start foreground OpenVPN processes with `asyncio.create_subprocess_exec`
and argument arrays, never a command shell. Drain process output continuously,
bound retained logs, track process groups, and await termination on shutdown.
[Python subprocess documentation](https://docs.python.org/3/library/asyncio-subprocess.html).

Recommend `aiohttp` for the private control API: its server can share one event
loop with the supervisor, serve HTTPS through a Python `ssl.SSLContext`, and own
background-task startup/cleanup. Run a single application process; do not add
multiple API workers that could each try to own the same OpenVPN processes.
Use explicit request validation; Python type hints do not validate incoming JSON.
[aiohttp server reference](https://docs.aiohttp.org/en/stable/web_reference.html),
[application lifecycle](https://docs.aiohttp.org/en/stable/web_advanced.html), and
[Python TLS](https://docs.python.org/3/library/ssl.html).

Require control-client certificates and check the authorized client identity.
The implemented v2 design persists desired work in the webapp database before
delivery. Daemon ACKs are atomic but temporary and bound to a boot/session;
serialize snapshot acceptance with reconciliation. See the v2 API contract.
Use `cryptography` for certificate/CRL inspection and verification where the daemon
must reject missing, expired, or invalid trust material before starting OpenVPN.
Parsing a certificate or CRL is not itself signature verification.
[X.509 and CRL APIs](https://cryptography.io/en/latest/x509/reference/).

The proposed direct Python dependencies are `aiohttp` and `cryptography`; both
have transitive dependencies that must be pinned in a reproducible lock file.
The daemon needs Python plus OpenVPN at runtime, but no ORM, database driver,
task broker, or web UI framework. Pin tested stable versions and container images
during M1; use compatible prebuilt wheels where available.

Communicate with OpenVPN through its Unix management sockets rather than adding
a second OpenVPN control protocol.
[OpenVPN management interface](https://openvpn.net/community-docs/management-interface/).

## Webapp security dependencies if Go is selected

Use Go's certificate/CRL primitives in the webapp for the proposed per-instance PKI; use supported
OpenVPN tooling for OpenVPN-specific static key formats. Keep algorithm choices
within established library implementations, not handwritten cryptography.
[Go X.509 primitives](https://pkg.go.dev/crypto/x509).

The initial non-standard Go webapp dependencies should be the two database drivers and
`golang.org/x/crypto` for Argon2id password hashing. Pin reviewed versions and retain
the lock files. Follow current password-hashing guidance and bound login work to
avoid resource exhaustion. [OWASP password storage guidance](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).

Go includes cross-origin request protection in supported releases. Combine it
with server-side sessions, secure cookie policy, expected-host checks, and
appropriate CSRF tokens for forms; safe HTTP methods must not mutate state.
[Go cross-origin protection](https://pkg.go.dev/net/http#CrossOriginProtection).
