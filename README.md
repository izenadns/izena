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

- Environments that hold DNS connections and bound access
- Bundled DNS connectors; credentials are encrypted and write-only after save
- Local users, plus optional OIDC and LDAP sign-in through Dex
- Local groups, and directory groups mapped from OIDC or LDAP at sign-in
- Role grants, service accounts, and personal API tokens
- Audit events that keep names and IDs after resources are renamed or deleted
- PostgreSQL or SQLite for application state (one Izena process per SQLite
  directory)

## Install

Published artifacts:

- [Linux amd64 and arm64 binaries](https://github.com/izenadns/izena/releases)
- OCI image `ghcr.io/izenadns/izena`
- [Helm chart](https://github.com/izenadns/izena-helm-chart)

The HTTP contract is [`api/openapi.yaml`](api/openapi.yaml).

### Container

Mount secret and config files into the container and point the `*_FILE`
variables at those paths. For SQLite, mount a writable data directory as well.

```sh
mkdir -p /var/lib/izena /etc/izena
openssl rand -base64 32 >/etc/izena/encryption-key
# also create /etc/izena/admin-password and optional identity-providers.json

docker run --name izena --rm -p 8080:8080 \
  -e IZENA_DATABASE_URL=file:///var/lib/izena \
  -e IZENA_PUBLIC_URL=https://dns.example.test \
  -e IZENA_ENCRYPTION_KEY_FILE=/run/izena/encryption-key \
  -e IZENA_BOOTSTRAP_ADMIN_EMAIL=admin@example.test \
  -e IZENA_BOOTSTRAP_ADMIN_PASSWORD_FILE=/run/izena/admin-password \
  -e IZENA_IDENTITY_PROVIDERS_FILE=/run/izena/identity-providers.json \
  -v /var/lib/izena:/var/lib/izena \
  -v /etc/izena/encryption-key:/run/izena/encryption-key:ro \
  -v /etc/izena/admin-password:/run/izena/admin-password:ro \
  -v /etc/izena/identity-providers.json:/run/izena/identity-providers.json:ro \
  ghcr.io/izenadns/izena:<version>
```

For PostgreSQL, set `IZENA_DATABASE_URL` to a `postgres://` or `postgresql://`
URL and omit the SQLite data volume. Pin a release tag rather than `latest`.
On Kubernetes, prefer the Helm chart for values and secret wiring.

## Configuration

Required:

- `IZENA_DATABASE_URL` — PostgreSQL (`postgres://` / `postgresql://`) or SQLite
  (`file:///var/lib/izena` for a private writable directory)
- `IZENA_PUBLIC_URL` — browser origin (HTTPS outside development)
- `IZENA_ENCRYPTION_KEY_FILE` — path to a file with a base64-encoded 32-byte key
  (`openssl rand -base64 32`)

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

Sign-in through OIDC or LDAP does not grant access by itself. Create Izena
groups (local, OIDC, or LDAP) and assign roles there. For directory groups, set
`groups_claim` (OIDC) or `group_search` (LDAP), then create a matching group
under Identities. Membership updates when the user signs in. Keep at least one
direct global administrator and one direct environment owner; group grants do
not count toward those minimums.

## Develop

Toolchains: Go 1.27.4, Node.js 26.13.1, pnpm 12.18.0, and Python 3.10+.

```sh
make bootstrap
make dev
```

`make dev` can pick the database and DNS fixtures interactively; set
`DB_ENGINE=sqlite` or `DNS_PROVIDERS=...` to skip the menu. In a second
terminal, `make dev-seed` loads demo data into the running session.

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
