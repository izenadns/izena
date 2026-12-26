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

### Container

For SQLite, give the container user (UID 65532) a private, writable
`/var/lib/izena` directory. Put the encryption key and initial administrator
password in separate files under `/etc/izena` readable by that user.
Set `IZENA_VERSION` to a published image tag.

```sh
docker run --name izena --rm -p 8080:8080 \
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

For PostgreSQL, set `IZENA_DATABASE_URL` to a `postgres://` or `postgresql://`
URL and omit the SQLite data volume.
On Kubernetes, prefer the Helm chart for values and secret wiring.

### PostgreSQL replicas

Use the same database, release, public URL, encryption key and identity
settings on every replica. Each replica needs access to all DNS providers.

- Use direct or session-pooled connections. Budget 26 connections per replica
  by default (12 for Izena, 8 for OpenFGA, 5 for Dex and 1 listener).
  `IZENA_DATABASE_MAX_CONNS` changes the Izena pool only.
- Drain all old replicas before starting a new release. Finish outstanding DNS
  work or let its deadlines expire before configuring shared storage.
- Keep a single writable primary during failover.
- Allow up to `IZENA_DNS_HEALTH_TIMEOUT` per shared registration when
  sizing startup probes. Izena checks these routes before serving traffic.
- Disable automatic retries for DNS writes in clients and proxies.

## Configuration

Required:

- `IZENA_DATABASE_URL` — PostgreSQL (`postgres://` / `postgresql://`) or SQLite
  (`file:///var/lib/izena` for a private writable directory)
- `IZENA_PUBLIC_URL` — browser origin (HTTPS outside development)
- `IZENA_ENCRYPTION_KEY_FILE` — path to a file with a base64-encoded 32-byte key
  (`openssl rand -base64 32`)

Back up the encryption key with the database and reuse it on restart.
Backups can contain encrypted zone names, identifiers and transfer addresses
from the 30-minute inventory cache and records from the ten-second detail cache.
`IZENA_HTTP_ADDR` defaults to `:8080`.

### Bootstrap

On an empty database, set an administrator, a service account, or both:

- `IZENA_BOOTSTRAP_ADMIN_EMAIL` and `IZENA_BOOTSTRAP_ADMIN_PASSWORD_FILE`
  (optional `IZENA_BOOTSTRAP_ADMIN_DISPLAY_NAME`)
- `IZENA_BOOTSTRAP_SERVICE_ACCOUNT_NAME` and
  `IZENA_BOOTSTRAP_SERVICE_ACCOUNT_SECRET_FILE` (32–256 character secret)

Both become global administrators and own the first environment
(`IZENA_BOOTSTRAP_ENVIRONMENT_NAME`, default `Default`). Drop the bootstrap
variables after the first successful start.

### Identity providers

Local passwords are enabled by default. Point
`IZENA_IDENTITY_PROVIDERS_FILE` at a JSON file with optional top-level `oidc`
and `ldap` objects (at most one of each). Keep secrets in separate absolute
paths referenced from that JSON. `IZENA_AUTH_METHOD_ORDER` lists password
sources as `local` and/or `ldap` (default `local,ldap`). OIDC stays available
when configured.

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

OIDC needs HTTPS, verified email, and PKCE. The redirect URI is
`IZENA_PUBLIC_URL` + `/callback`. LDAP uses LDAPS by default, or StartTLS when
`start_tls` is true.

Directory sign-in alone grants no access. Group mapping requires
`groups_claim` (OIDC) or `group_search` (LDAP) and matching Izena groups
with assigned roles. Keep at least one direct global administrator and
one direct owner per environment.

### Audit history

System administrators can query `GET /api/v1/audit-events` for
identity, credential, grant, sign-out and DNS events across all environments.
Use `action=identity.group.create&status=succeeded` to find successful
group creations. The filter choices endpoint requires a `dimension`.
To list actors for those same events, request
`GET /api/v1/audit-filter-choices?dimension=actor&action=identity.group.create&status=succeeded`.

Historical identifiers survive deletion. For bearer requests, `actor_id`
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
and limits other instruments to 2,000 series per instrument. This policy
overrides `OTEL_GO_X_CARDINALITY_LIMIT` so distinct audit counts retain
their labels.

Scrape each replica separately. Request, job and audit finalization failure
metrics are local to each process. One replica publishes `izena.audit.events`
for the installation, grouped by action, resource type, status, environment ID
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
