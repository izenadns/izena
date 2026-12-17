# Izena

[![Ko-fi](https://img.shields.io/badge/Ko--fi-Support%20me-ff5e5b?logo=ko-fi&logoColor=white)](https://ko-fi.com/xabinapal)

Izena is a self-hosted DNS administration layer. Operators and automation use
one web UI and HTTP API to manage identities, environments, provider
connections, access grants, and audit history. DNS data stays on the connected
provider; Izena does not store a second copy of desired DNS state.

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

- Use direct or session-pooled connections. Allow one extra connection per
  replica for the River listener and keep sessions open throughout DNS writes.
- Keep a single writable primary during failover.
- Disable automatic retries for DNS writes in clients and proxies.

## Configuration

Required:

- `IZENA_DATABASE_URL` — PostgreSQL (`postgres://` / `postgresql://`) or SQLite
  (`file:///var/lib/izena` for a private writable directory)
- `IZENA_PUBLIC_URL` — browser origin (HTTPS outside development)
- `IZENA_ENCRYPTION_KEY_FILE` — path to a file with a base64-encoded 32-byte key
  (`openssl rand -base64 32`)

Back up the encryption key with the database and reuse it on restart.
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

Toolchains: Go 1.27.4, Node.js 26.13.1, pnpm 12.18.0, and Python 3.10+.

```sh
make bootstrap
make dev
```

The development server runs at [127.0.0.1:5173](http://127.0.0.1:5173).
The `session` process prints the sign-in credentials.

- `make dev-seed` loads demo data when DNS fixtures are enabled.
- `make dev DB_ENGINE=postgresql REPLICAS=2` starts two API replicas behind
  the development proxy.
  For multiple replicas, use OTLP or disable the shared Prometheus listener.

### DNS connectors

A connector is a versioned Wasm module built against
[`izena-connector-interface`](https://github.com/izenadns/izena-connector-interface)
(Go package `connector`, Wasm package `abi`). Izena loads the released `.wasm`
files, compiles them with wazero at startup, and proxies origin-bound HTTP for
the provider. The connector owns field layouts, credentials, and capability
flags. Izena owns authz, storage, and audit.

To add a provider, clone
[`izena-connector-template`](https://github.com/izenadns/izena-connector-template),
change the module path, rename `cmd/`, implement the provider under `internal/`,
then run `make test` and `make build` in that repo.

To ship it with Izena, append a row to [`connectors.tsv`](connectors.tsv):
`owner/repo`, SemVer tag, SHA-256 of the `.wasm` release asset. Run
`make prepare-connectors` so the file is downloaded, checksummed, and staged
under `internal/connector/assets/build` before `go build` or `go test`.

## License

[Apache License 2.0](LICENSE)
