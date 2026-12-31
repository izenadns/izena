# Izena

[![Ko-fi](https://img.shields.io/badge/Ko--fi-Support%20me-ff5e5b?logo=ko-fi&logoColor=white)](https://ko-fi.com/xabinapal)

Izena is a self-hosted DNS administration layer. Operators and automation use
one web UI and HTTP API to manage identities, environments, provider
connections, access grants, and audit history. The connected provider remains
the source of truth for DNS data.

The binary includes the browser client, Dex for sign-in, and OpenFGA for
authorization. Bundled Wasm connectors adapt each DNS provider. The UI and API
only offer what that connector reports for a connection.

## Features

- Environments with separate DNS connections, access controls and dashboards
- Bundled DNS connectors; credentials are encrypted and write-only after save
- Local users, plus optional OIDC and LDAP sign-in through Dex
- Local groups, and directory groups mapped from OIDC or LDAP at sign-in
- Role grants, service accounts, and personal API tokens
- Audit events that keep names and IDs after resources are renamed or deleted
- PostgreSQL or SQLite for application state (one Izena process per SQLite
  directory)
- Shared health checks and inventory across PostgreSQL replicas
- Automatic discovery of zone transfers and failover through one group
  of management endpoints per shared DNS store

## Install

Published artifacts:

- [Linux amd64 and arm64 binaries](https://github.com/izenadns/izena/releases)
- OCI image `ghcr.io/izenadns/izena`
- [Helm chart](https://github.com/izenadns/izena-helm-chart)

The HTTP contract is [`api/openapi.yaml`](api/openapi.yaml).

Build from source with the [development toolchains](#develop).

```sh
make bootstrap
make build
bin/izena -version
```

Configure the database, the public origin and the [first administrator](#bootstrap),
then run `bin/izena`. Forward the entire public origin, including the browser
assets and authentication routes, to the HTTP listener. Terminate TLS at the
proxy and preserve the public host.

Route traffic using `/health/ready` and check process liveness at `/health/live`.
Allow more than `IZENA_SHUTDOWN_TIMEOUT` (default 30s) for graceful shutdown.

### Container

For SQLite, give the container user (UID 65532) a private, writable
`/var/lib/izena` directory. Put the encryption key and initial administrator
password in separate files under `/etc/izena` readable by that user.
Set `IZENA_VERSION` to a published image tag.

`make image` builds `izena:dev` for Linux amd64. Set
`IMAGE_PLATFORMS=linux/arm64` for ARM. Use `izena:dev` in place of the
published image below.

The example assumes the reverse proxy runs on the Docker host. If you increase
`IZENA_SHUTDOWN_TIMEOUT`, increase Docker’s `--stop-timeout` accordingly.

```sh
docker run --name izena --rm --stop-timeout 35 -p 127.0.0.1:8080:8080 \
  -e IZENA_DATABASE_URL=file:///var/lib/izena \
  -e IZENA_PUBLIC_URL=https://dns.example.test \
  -e IZENA_ENCRYPTION_KEY_FILE=/run/izena/encryption-key \
  -e IZENA_BOOTSTRAP_ADMIN_EMAIL=admin@example.test \
  -e IZENA_BOOTSTRAP_ADMIN_PASSWORD_FILE=/run/izena/admin-password \
  -v /var/lib/izena:/var/lib/izena \
  -v /etc/izena/encryption-key:/run/izena/encryption-key:ro \
  -v /etc/izena/admin-password:/run/izena/admin-password:ro \
  "ghcr.io/izenadns/izena:${IZENA_VERSION:?set a release tag}"
```

For PostgreSQL, omit the SQLite data volume. On Kubernetes, prefer the Helm
chart for values and secret wiring.

### PostgreSQL replicas

Use a dedicated database with a single writable primary, including during
failover. Give the application role permission to create schemas and tables
and use `public` as its default schema. Izena runs migrations at startup.
Bun and River use `izena_app`, OpenFGA uses `openfga` and Dex uses `public`.

Each application revision commits with its Bun history row. If a revision
fails, startup stops. The next startup retries the pending revision.

- Use direct or session-pooled connections for advisory locks and River's
  listener. By default, budget 26 connections per replica (12 for Izena,
  8 for OpenFGA, 5 for Dex and 1 listener). Leave room for startup probes
  and migrations. `IZENA_DATABASE_MAX_CONNS` changes the Izena pool only.
- Set role-level statement and lock timeouts. Some native database operations
  can outlive a request. Allow time for migrations during startup.
- Use the same build, database, public URL, encryption key and session settings
  on every replica. Configure the same identity providers in the same order.
  Requests can move between replicas without sticky sessions. Replicas share
  sign-in limits through PostgreSQL.
- Drain old replicas before changing builds.
- Give each replica access to all DNS providers. Finish outstanding DNS
  work or let its deadlines expire before configuring shared storage.
- Allow up to `IZENA_DNS_HEALTH_TIMEOUT` per shared registration when
  sizing startup probes. Izena checks these routes before serving traffic.
- Disable automatic retries for DNS writes in clients and proxies.

## Configuration

Set these environment variables before starting the process.

- `IZENA_DATABASE_URL` — a PostgreSQL URL or a SQLite directory URL.
  For SQLite, use a private, writable directory such as `file:///var/lib/izena`.
  For PostgreSQL, use `postgres://` or `postgresql://` with a single host and
  database name. Specify `sslmode=verify-full` for a remote database.
  Put credentials and the server address in the URL authority.
  Use lowercase TLS options once each. Encode spaces as `%20` in certificate
  paths. PostgreSQL reads `+` literally. Leave `PGHOSTADDR` and `PGSERVICE` unset.
  Omit `service`, `search_path`, `options` and `pool_*` query parameters.
  Izena manages the schemas and pool settings.
  A shorter positive `connect_timeout` limits individual connection attempts
  in the application and OpenFGA pools.
- `IZENA_PUBLIC_URL` — the browser origin, for example
  `https://izena.example.test`. Use HTTPS. With `IZENA_DEV_MODE=true`,
  HTTP is allowed for `localhost` and loopback addresses only.
- `IZENA_ENCRYPTION_KEY_FILE` — a file containing a base64-encoded 32-byte
  key (`openssl rand -base64 32`). Reuse it across restarts. Back up the key
  securely and restore it with a consistent backup of the database.
  Backups can contain encrypted zone names, identifiers and transfer addresses
  from the 30-minute inventory cache and records from the ten-second detail cache.

`IZENA_HTTP_ADDR` defaults to `:8080`. Set `IZENA_TRUSTED_PROXY_CIDRS` to a
comma-separated list of CIDR ranges. Include only proxies that control
`X-Forwarded-For`. Sign-in limits use the peer address unless the peer is
trusted. Only trusted peers can supply a parent trace through `traceparent`.
Requests from other peers start a new trace with a link to any valid incoming
trace.

### Bootstrap

On an empty database, configure a local administrator, a service account, or
both. If local sign-in is disabled, including LDAP-only or OIDC-only setups,
bootstrap a service account to establish initial access.

- Set `IZENA_BOOTSTRAP_ADMIN_EMAIL` and `IZENA_BOOTSTRAP_ADMIN_PASSWORD_FILE`
  for a local browser administrator. Set `IZENA_BOOTSTRAP_ADMIN_DISPLAY_NAME`
  to customize the display name. Change the temporary password at first
  sign-in. Local passwords default to 12–72 characters and always have a
  72-byte UTF-8 limit. Set `IZENA_PASSWORD_MIN_LENGTH` and
  `IZENA_PASSWORD_MAX_LENGTH` to adjust the character limits.
- Set `IZENA_BOOTSTRAP_SERVICE_ACCOUNT_NAME` and
  `IZENA_BOOTSTRAP_SERVICE_ACCOUNT_SECRET_FILE` for automation. Supply a random
  secret of 32–256 characters. The initial OAuth client ID is
  `izena-machine-00000000-0000-4000-8000-000000000001`.
  See [API credentials](#api-credentials) for the token exchange.

Use an email address of at most 254 bytes and a service account name of at most
128 characters. Passwords and service account secrets must be single lines
without control characters.

Each initial identity becomes a global administrator and owns the first
environment (`IZENA_BOOTSTRAP_ENVIRONMENT_NAME`, default `Default`, up to 200 characters).
Retry interrupted setup with the same identities, environment, secrets and key.
Remove the bootstrap variables after the first successful start. Restarting
preserves revocations, deletions and grant changes.

### Identity providers

The embedded issuer publishes its supported grants at
`/.well-known/openid-configuration`. Browser sign-in uses an authorization
code with S256 PKCE. `IZENA_LOGIN_STATE_TIMEOUT` sets the lifetime of both
the Dex authorization request and the application login state. It defaults
to `10m`. Use `POST /auth/logout` to sign out of the application and cancel
pending sign-ins. The OIDC `/logout` endpoint ends only the issuer session.

Local passwords are enabled by default. Point
`IZENA_IDENTITY_PROVIDERS_FILE` at a JSON file with optional top-level `oidc`
and `ldap` objects (at most one of each). Keep secrets in separate absolute
paths referenced from that JSON.

Leave `IZENA_AUTH_METHOD_ORDER` unset to try local passwords first and LDAP
only when configured. To choose the order explicitly, list `local` and/or
`ldap` separated by a comma. Listing `ldap` requires an LDAP configuration.
OIDC remains available when configured. To use only OIDC, configure it and
set `IZENA_AUTH_METHOD_ORDER` to an empty string.

```json
{
  "oidc": {
    "issuer": "https://identity.example.test/tenant",
    "client_id": "izena",
    "client_secret_file": "/run/izena/oidc-client-secret",
    "scopes": ["profile", "email", "groups"],
    "groups_claim": "groups"
  },
  "ldap": {
    "host": "ldap.example.test:636",
    "bind_dn": "cn=izena,dc=example,dc=test",
    "bind_password_file": "/run/izena/ldap-bind-password",
    "user_search": {
      "base_dn": "ou=people,dc=example,dc=test",
      "id_attr": "entryUUID",
      "email_attr": "mail",
      "name_attr": "cn"
    },
    "group_search": {
      "base_dn": "ou=groups,dc=example,dc=test",
      "filter": "(objectClass=groupOfNames)",
      "name_attr": "cn",
      "user_matchers": [{ "user_attr": "DN", "group_attr": "member" }]
    }
  }
}
```

OIDC needs HTTPS, a verified email, a `name` claim, and PKCE. The redirect URI is
`IZENA_PUBLIC_URL` + `/callback`. LDAP uses LDAPS by default, or StartTLS when
`start_tls` is true.

### Identities and access

Open **Identities** as a system administrator to manage users, groups,
service accounts and direct administrator grants. The same operations are
available through the [HTTP API](api/openapi.yaml).

- Local users must replace their initial password and any password reset
  by an administrator. The session menu also offers a voluntary change.
  External providers own their users’ profiles and passwords.
- Izena identifies a directory account by provider, issuer and account ID.
  A matching email alone never merges accounts across providers. An
  administrator can reserve an email for a specific provider before sign-in.
- Choose members for a local group. To link a directory group, configure
  `groups_claim` for OIDC or `group_search` for LDAP. Izena refreshes each
  user's linked memberships at sign-in. The same group name under another
  provider represents a separate source.
- Signing in through a directory alone grants no roles. A group can grant
  global administration to its members. Retain at least one direct
  administrator with a usable sign-in or service credential. A group grant
  alone does not satisfy this check. Keep at least one usable direct owner
  per environment.
- Under **Access**, grant a viewer, operator, administrator or owner role
  within an environment. Only owners can change ownership or delete it.
  System administrators have owner access to every environment.
  Grant creation and updates require `scope`. Use `environment` for the
  whole environment or `selected_items` with explicit `targets`.
  In Izena, each target pairs a `dns.server` parent with a zone ID.

### Sessions

Sign-in uses cookies, JavaScript and Web Locks. Tabs share a browser session.
If two tabs submit credentials at once, finish the first sign-in and choose
**Open Izena** in the other tab.

Interaction in a visible tab renews the idle deadline
(`IZENA_SESSION_IDLE_TIMEOUT`, default 1h). Background polling leaves it
unchanged. The absolute deadline (`IZENA_SESSION_ABSOLUTE_TIMEOUT`, default
12h) still requires a new sign-in.

`GET /api/v1/system/version` is public. `GET /api/v1/session` and
`GET /api/v1/system/capabilities` require a valid session.

### API credentials

Choose **Personal tokens** in the session menu or open a service account in
**Identities**. The [HTTP API](api/openapi.yaml) accepts the same operations.
Browser mutations require a same-origin request and the current session's
`csrf_token` in `X-CSRF-Token`.

- A signed-in user can create a personal token at `POST /api/v1/users/me/tokens`
  with `{"name":"CLI","grants":[]}`. Personal tokens cannot administer the
  directory or manage credentials. An empty grant list follows the owner's
  current permissions. Each grant limits the token to an `environment_id`
  and `role`, optionally narrowed to a registered `parent` or one `item_id`
  within it.
- Administrators manage service accounts at `/api/v1/service-accounts` and
  issue credentials at `POST /api/v1/service-accounts/{id}/tokens` with
  `{"name":"automation"}`. New accounts start without grants. Use
  `PUT /api/v1/system/administrators/service_account/{id}` to grant global
  administration and `DELETE` on the same path to revoke it.

Creation returns an initial access token and the OAuth client secret once.
Store the secret securely. To obtain another access token, send a form-encoded
`POST /token` with `grant_type=client_credentials`, `client_id` and
`client_secret`. Use `Authorization: Bearer <access_token>` on API requests.
Izena checks the Dex client, credential status and owner on each request.
Disabling a user or service account also disables its active credentials.
Re-enabling the account leaves those credentials disabled until explicitly
enabled.

### Audit history

System administrators can query `GET /api/v1/audit-events` across all
environments. For one environment, use **Audit** or the `audit-events` and
`audit-filter-choices` endpoints under `/api/v1/environments/{id}`.
Filter by `parent` using `kind:uuid` and by `item_id` within that parent.
Use `action=identity.group.create&status=succeeded` to find successful
group creations. The filter choices endpoint requires a `dimension`.
To list actors for those same events, request
`GET /api/v1/audit-filter-choices?dimension=actor&action=identity.group.create&status=succeeded`.

Audit events expire after 90 days by default. Set `IZENA_AUDIT_RETENTION_DAYS`
to at least 20 to preserve the dashboard window, or `0` to keep all history.
Use the same value on every replica. Cleanup runs hourly and at startup
unless it already ran in the same UTC hour. It permanently deletes expired
events of every status based on `created_at`.

Historical identifiers survive resource deletion. For bearer requests, `actor_id`
identifies the owner and `details.credential_id` identifies the credential
used. An event that remains `started` has an unknown outcome. Check the
current resource state before repeating an operation.

### Provider request limits

Replicas share each connector's request limit per origin. Connectors can
set their own defaults. The fallback is 100 requests per second with a burst
of 20. When `burst` exceeds 1, ordinary reads leave one credit for writes.

Set `IZENA_DNS_PROVIDER_LIMITS` identically on all replicas to override these
limits. An exact origin takes precedence over `*`, which overrides every
connector default. Use lowercase origins without paths or default ports.
Both `rate` and `burst` accept integers from 1 to 10,000.

```sh
IZENA_DNS_PROVIDER_LIMITS='{"https://dns.example.org":{"rate":3,"burst":12}}'
```

### Observability

Logs go to stderr as JSON. Set `IZENA_LOG_FORMAT=text` for plain text and
`IZENA_LOG_LEVEL` to change the log level. Telemetry export is off by default.
Set `OTEL_SDK_DISABLED=true` to disable both OTLP and Prometheus.

- **OTLP** — Set `OTEL_EXPORTER_OTLP_ENDPOINT` and choose `otlp` for
  `OTEL_TRACES_EXPORTER`, `OTEL_METRICS_EXPORTER` or `OTEL_LOGS_EXPORTER`.
  Pass collector credentials in `OTEL_EXPORTER_OTLP_HEADERS`. Certificates
  require HTTPS. If set, `OTEL_EXPORTER_OTLP_INSECURE` must match the URL scheme.
- **Prometheus** — Set `OTEL_METRICS_EXPORTER=prometheus` or `otlp,prometheus`.
  Keep `http://localhost:9464/metrics` private. The listener has no TLS or
  authentication. Use `OTEL_EXPORTER_PROMETHEUS_HOST` and
  `OTEL_EXPORTER_PROMETHEUS_PORT` to change the listener address.

Prometheus keeps every series. OTLP keeps every observable gauge series
and limits other instruments to 2,000 series per instrument.

Scrape each replica separately. Request, job and audit finalization failure
metrics are local to each process. One replica publishes `izena.audit.events`
for retained events, grouped by action, resource type, status, environment ID
and environment name. Counts refresh every five minutes. Check
`izena.census.audit.observed` for the last successful sample and
`izena.census.publisher.epoch` for publisher changes.

## Develop

Use Go 1.27.5, Node.js 26.13.1, pnpm 12.18.0, Python 3.10+, Make, curl,
OpenSSL and Docker with Compose v2. The Go race detector needs a C compiler.

```sh
make bootstrap
make dev
```

Open [127.0.0.1:5173](http://127.0.0.1:5173). By default, the `session` process
prints `admin@example.test` and the generated password when local sign-in is
enabled. Supplied passwords and PowerDNS keys stay out of the session log.

The API listens on port 8080. Disposable PostgreSQL uses 55432, OIDC uses
26001 and LDAPS uses 27001. Set `IZENA_OIDC_HOST_PORT` and `IZENA_LDAP_HOST_PORT`
to move the identity providers. Supplying `IZENA_DATABASE_URL` or
`IZENA_IDENTITY_PROVIDERS_FILE` skips both provider fixtures.
If you supply `IZENA_DATABASE_URL`, set a persistent `IZENA_ENCRYPTION_KEY_FILE`
and provide bootstrap credentials for a new installation.

- Run `make dev-seed` in another terminal to populate the disposable session
  with environments, users, groups, directory mappings, service accounts,
  tokens and grants. Use the same `IZENA_WEB_PORT` if you changed it.
  The launcher creates a temporary administrator service account for seeding,
  including when local sign-in is disabled. Supplying a database URL or a
  service account secret disables seeding.
  Demo directory users and mappings use only the disposable identity providers.
  With PowerDNS, Production demonstrates transfers in both directions and
  a relay. Staging shares one database across `pdns` and `pdns-peer`.
  Stop either process in the dev console to test failover.
- **Cloudflare seeding writes to your real account.** Select Cloudflare in
  the picker or start with `make dev DNS_PROVIDERS=cloudflare`. Use a dedicated
  test zone. In the terminal where you run `make dev-seed`, export
  `IZENA_CLOUDFLARE_API_TOKEN`, `IZENA_CLOUDFLARE_ACCOUNT_ID` and
  `IZENA_CLOUDFLARE_ZONE`. The seeder creates the zone if missing and adds
  two A records and one AAAA record at `izena-demo-pool.<zone>` if absent.
  Stopping the session leaves these resources in Cloudflare. Remove the
  records you added and any zone created for the demo manually.
- `make dev DB_ENGINE=sqlite` uses a private session directory for SQLite.
  Multiple replicas require PostgreSQL.
- `make dev REPLICAS=2` runs two API instances behind the development proxy.
  For multiple replicas, use OTLP or disable the shared Prometheus listener.
- `make dev TELEMETRY=lgtm` adds Grafana on port 23000 and an OTLP HTTP
  receiver on 24318. Use `make dev DEV_TUI=false` to skip the picker and
  display plain logs.

Run `make help` for all targets. Use `make generate` after changing the
OpenAPI contract. Run `make test` for unit tests. Install Chromium with
`make playwright-install` before running `make ci`. Run `make test-integration`
separately against disposable PostgreSQL and repeat with `DB_ENGINE=sqlite`.
`make test-e2e` runs the browser suite with stubbed API responses.
Playwright starts Vite automatically unless
`E2E_BASE_URL` points to an existing frontend.

### DNS connectors

Start with the [connector template](https://github.com/izenadns/izena-connector-template).
Test provider behavior in the connector repository. Izena tests the
[shared interface](https://github.com/izenadns/izena-connector-interface)
with `make test-integration DB_ENGINE=postgresql` or `DB_ENGINE=sqlite`.

To bundle a connector, add its repository, release tag and Wasm SHA-256 to
[`connectors.tsv`](connectors.tsv), then run `make prepare-connectors`.

## License

[Apache License 2.0](LICENSE)
