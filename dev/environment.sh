#!/bin/sh
set -eu

validate_port() {
  port=$1
  case "${port}" in
    ''|*[!0-9]*) echo "development ports must be integers between 1 and 65535" >&2; return 2 ;;
  esac
  while [ "${port#0}" != "${port}" ]; do port=${port#0}; done
  if [ "${#port}" -gt 5 ] || [ -z "${port}" ] || [ "${port}" -gt 65535 ]; then
    echo "development ports must be integers between 1 and 65535" >&2
    return 2
  fi
  printf '%s' "${port}"
}
IZENA_HTTP_PORT=$(validate_port "${IZENA_HTTP_PORT:-8080}")
export IZENA_HTTP_PORT
IZENA_WEB_PORT=$(validate_port "${IZENA_WEB_PORT:-5173}")
export IZENA_WEB_PORT
if [ "${IZENA_HTTP_PORT}" = "${IZENA_WEB_PORT}" ]; then
  echo "IZENA_HTTP_PORT and IZENA_WEB_PORT must differ" >&2
  exit 2
fi

project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "${project_root}"

PDNS_VERSION=${PDNS_VERSION:-5.0}
IZENA_PDNS_IMAGE=$("${project_root}/dev/pdns-image.sh" "${PDNS_VERSION}")
export PDNS_VERSION IZENA_PDNS_IMAGE

echo "Preparing the development supervisor..."
process_compose=$(go tool -n process-compose)

fixture_dir=$(mktemp -d "${TMPDIR:-/tmp}/izena-dev.XXXXXX")
compose_project=
supervisor_pid=
seed_registered=false

cleanup() {
  cleanup_code=$?
  trap '' INT TERM
  if [ -n "${supervisor_pid}" ]; then
    kill -TERM "${supervisor_pid}" 2>/dev/null || true
    wait "${supervisor_pid}" 2>/dev/null || true
  fi
  if [ -n "${compose_project}" ]; then
    if ! docker compose down --timeout 35 --volumes >/dev/null; then
      echo "Failed to remove development Compose project ${compose_project}" >&2
      if [ "${cleanup_code}" -eq 0 ]; then cleanup_code=1; fi
    fi
  fi
  if [ "${seed_registered}" = true ]; then
    if ! python3 "${project_root}/dev/seed.py" --unregister "${fixture_dir}"; then
      echo "Failed to remove the development session descriptor" >&2
      if [ "${cleanup_code}" -eq 0 ]; then cleanup_code=1; fi
    fi
  fi
  rm -rf "${fixture_dir}"
  exit "${cleanup_code}"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

umask 077
compose_project="izena-dev-$$"
export COMPOSE_PROJECT_NAME="${compose_project}"
export COMPOSE_FILE="${project_root}/dev/docker-compose.yaml"

export IZENA_POSTGRES_PASSWORD="${IZENA_POSTGRES_PASSWORD:-$(openssl rand -hex 24)}"
export IZENA_PDNS_API_KEY="${IZENA_PDNS_API_KEY:-$(openssl rand -hex 24)}"
export IZENA_OIDC_HOST_PORT="${IZENA_OIDC_HOST_PORT:-26001}"
export IZENA_LDAP_HOST_PORT="${IZENA_LDAP_HOST_PORT:-27001}"
export IZENA_DATABASE_URL="postgres://izena:${IZENA_POSTGRES_PASSWORD}@127.0.0.1:${IZENA_POSTGRES_HOST_PORT:-55432}/izena?sslmode=disable"
export IZENA_PDNS_PRIMARY_IP="${IZENA_PDNS_PRIMARY_IP:-10.253.0.10}"
export IZENA_PDNS_URL="http://127.0.0.1:${IZENA_PDNS_HOST_PORT:-58081}"
export IZENA_PDNS_PRIMARY_URL="http://127.0.0.1:${IZENA_PDNS_PRIMARY_HOST_PORT:-58082}"
export IZENA_PDNS_SECONDARY_URL="http://127.0.0.1:${IZENA_PDNS_SECONDARY_HOST_PORT:-58083}"
export IZENA_HTTP_ADDR="127.0.0.1:${IZENA_HTTP_PORT}"
export IZENA_PUBLIC_URL="http://127.0.0.1:${IZENA_WEB_PORT}"
export IZENA_DEV_API_URL="http://127.0.0.1:${IZENA_HTTP_PORT}"
export IZENA_DEV_MODE=true
export IZENA_LOG_FORMAT="${IZENA_LOG_FORMAT:-text}"
export IZENA_LOG_SOURCE="${IZENA_LOG_SOURCE:-true}"

export IZENA_DEV_LDAP_CA_FILE="${fixture_dir}/ldap-fixture-ca.crt"
export IZENA_DEV_OIDC_SECRET_FILE="${fixture_dir}/oidc-client-secret"
export IZENA_DEV_LDAP_PASSWORD_FILE="${fixture_dir}/ldap-bind-password"
export IZENA_IDENTITY_PROVIDERS_FILE="${fixture_dir}/identity-providers.json"
cat >"${IZENA_IDENTITY_PROVIDERS_FILE}" <<EOF
{
  "providers": [
    {
      "id": "oidc-fixture",
      "name": "OIDC fixture",
      "type": "oidc",
      "oidc": {
        "issuer": "http://127.0.0.1:${IZENA_OIDC_HOST_PORT}/dex",
        "client_id": "example-fixture",
        "client_secret_file": "${IZENA_DEV_OIDC_SECRET_FILE}",
        "scopes": ["profile", "email", "groups"]
      }
    },
    {
      "id": "ldap-fixture",
      "name": "LDAP fixture",
      "type": "ldap",
      "ldap": {
        "host": "127.0.0.1:${IZENA_LDAP_HOST_PORT}",
        "root_ca_file": "${IZENA_DEV_LDAP_CA_FILE}",
        "bind_dn": "cn=admin,dc=example,dc=test",
        "bind_password_file": "${IZENA_DEV_LDAP_PASSWORD_FILE}",
        "user_search": {
          "base_dn": "ou=people,dc=example,dc=test",
          "id_attr": "uid",
          "email_attr": "mail",
          "name_attr": "cn"
        }
      }
    }
  ]
}
EOF

openssl rand -base64 32 >"${fixture_dir}/encryption-key"
if [ -n "${IZENA_BOOTSTRAP_ADMIN_PASSWORD:-}" ]; then
  printf '%s\n' "${IZENA_BOOTSTRAP_ADMIN_PASSWORD}" >"${fixture_dir}/admin-password"
  unset IZENA_BOOTSTRAP_ADMIN_PASSWORD
else
  python3 - <<'PYTHON' >"${fixture_dir}/admin-password"
import os
import secrets
import string

minimum = int(os.environ.get("IZENA_PASSWORD_MIN_LENGTH", "12"))
maximum = int(os.environ.get("IZENA_PASSWORD_MAX_LENGTH", "72"))
length = min(max(48, minimum), maximum)
print("".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(length)))
PYTHON
fi

export IZENA_ENCRYPTION_KEY_FILE="${fixture_dir}/encryption-key"
export IZENA_BOOTSTRAP_ADMIN_EMAIL="${IZENA_BOOTSTRAP_ADMIN_EMAIL:-admin@example.test}"
export IZENA_BOOTSTRAP_ADMIN_DISPLAY_NAME="${IZENA_BOOTSTRAP_ADMIN_DISPLAY_NAME:-Izena Administrator}"
export IZENA_BOOTSTRAP_ADMIN_PASSWORD_FILE="${fixture_dir}/admin-password"
export IZENA_BOOTSTRAP_ENVIRONMENT_NAME="${IZENA_BOOTSTRAP_ENVIRONMENT_NAME:-Default}"
openssl rand -hex 32 >"${fixture_dir}/service-account-secret"
export IZENA_BOOTSTRAP_SERVICE_ACCOUNT_NAME="development-seeder"
export IZENA_BOOTSTRAP_SERVICE_ACCOUNT_SECRET_FILE="${fixture_dir}/service-account-secret"

python3 "${project_root}/dev/seed.py" --register "$$" "${fixture_dir}"
seed_registered=true

docker compose up -d --wait
# Copy the disposable provider credentials once, after Compose reports healthy.
docker compose cp idpf-ldap:/etc/ldap/certs/fixture.crt "${IZENA_DEV_LDAP_CA_FILE}"
docker compose exec -T idpf-oidc sh -c \
  "sed -n '/^[[:space:]]*secret:/ { s/^[[:space:]]*secret:[[:space:]]*//; p; q; }' /tmp/identity-provider-fixtures.yaml" \
  >"${IZENA_DEV_OIDC_SECRET_FILE}"
docker compose exec -T idpf-ldap sh -c \
  "sed -n 's/^rootpw[[:space:]]*//p' /etc/ldap/slapd.conf | head -n 1" \
  >"${IZENA_DEV_LDAP_PASSWORD_FILE}"
for file in "${IZENA_DEV_LDAP_CA_FILE}" "${IZENA_DEV_OIDC_SECRET_FILE}" "${IZENA_DEV_LDAP_PASSWORD_FILE}"; do
  test -s "${file}"
done

status=0
"${process_compose}" --config "${project_root}/dev/process-compose.yaml" \
  --disable-dotenv --no-server --ordered-shutdown \
  --log-file "${fixture_dir}/supervisor.log" --tui="${DEV_TUI:-true}" <&0 &
supervisor_pid=$!
wait "${supervisor_pid}" || status=$?
supervisor_pid=
exit "${status}"
