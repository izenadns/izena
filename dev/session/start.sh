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

project_root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "${project_root}"

# Keep the terminal on stdout and return the selection on fd 4.
exec 3>&1
selection=$(python3 -B dev/session/configure.py 4>&1 1>&3) || {
  status=$?
  [ "${status}" -ne 130 ] || exit 0
  exit "${status}"
}
exec 3>&-
database_engine=${selection%%:*}
selection=${selection#*:}
DNS_PROVIDERS=${selection%%:*}
selection=${selection#*:}
PDNS_VERSION=${selection%%:*}
selection=${selection#*:}
TELEMETRY=${selection%%:*}
IZENA_DEV_REPLICAS=${selection#*:}
export DNS_PROVIDERS TELEMETRY IZENA_DEV_REPLICAS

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
    if ! python3 -B dev/session/seed.py --unregister "${fixture_dir}"; then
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

export COMPOSE_PROFILES=dev
set -- --namespace default
if [ "${IZENA_DEV_REPLICAS}" -gt 1 ]; then
  # Keep expansion disabled in the shared config. Only the validated count
  # belongs in the supervisor's numeric replicas field.
  printf 'processes:\n  api:\n    replicas: %s\n' "${IZENA_DEV_REPLICAS}" >"${fixture_dir}/replicas.yaml"
  set -- "$@" --config "${fixture_dir}/replicas.yaml"
  export IZENA_DEV_SESSION_DIR="${fixture_dir}"
  export IZENA_LOG_LEVEL="${IZENA_LOG_LEVEL:-debug}"
fi
if [ -z "${IZENA_DATABASE_URL:-}" ]; then
  case "${database_engine}" in
    postgresql)
      COMPOSE_PROFILES=dev,postgresql
      set -- "$@" --namespace postgresql
      export IZENA_POSTGRES_PASSWORD="${IZENA_POSTGRES_PASSWORD:-$(openssl rand -hex 24)}"
      IZENA_DATABASE_URL="postgres://izena:${IZENA_POSTGRES_PASSWORD}@127.0.0.1:${IZENA_POSTGRES_HOST_PORT:-55432}/izena?sslmode=disable"
      ;;
    sqlite)
      IZENA_DATABASE_URL=$(python3 -c 'import pathlib, sys; print(pathlib.Path(sys.argv[1]).resolve().as_uri())' "${fixture_dir}/database")
      ;;
  esac
fi
export IZENA_DATABASE_URL
export IZENA_DEV_DB_ENGINE="${database_engine}"
export IZENA_OIDC_HOST_PORT="${IZENA_OIDC_HOST_PORT:-26001}"
export IZENA_LDAP_HOST_PORT="${IZENA_LDAP_HOST_PORT:-27001}"
case ",${DNS_PROVIDERS}," in
  *,powerdns,*)
    COMPOSE_PROFILES="${COMPOSE_PROFILES},powerdns"
    set -- "$@" --namespace powerdns
    PDNS_VERSION=${PDNS_VERSION:-5.0}
    IZENA_PDNS_IMAGE=$("${project_root}/dev/pdns-image.sh" "${PDNS_VERSION}")
    export PDNS_VERSION IZENA_PDNS_IMAGE
    export IZENA_PDNS_API_KEY="${IZENA_PDNS_API_KEY:-$(openssl rand -hex 24)}"
    export IZENA_PDNS_PRIMARY_IP="${IZENA_PDNS_PRIMARY_IP:-10.253.0.10}"
    export IZENA_PDNS_URL="http://127.0.0.1:${IZENA_PDNS_HOST_PORT:-58081}"
    export IZENA_PDNS_PRIMARY_URL="http://127.0.0.1:${IZENA_PDNS_PRIMARY_HOST_PORT:-58082}"
    export IZENA_PDNS_SECONDARY_URL="http://127.0.0.1:${IZENA_PDNS_SECONDARY_HOST_PORT:-58083}"
    ;;
esac
if [ "${TELEMETRY}" = lgtm ]; then
  COMPOSE_PROFILES="${COMPOSE_PROFILES},lgtm"
  set -- "$@" --namespace telemetry
  export IZENA_GRAFANA_HOST_PORT="${IZENA_GRAFANA_HOST_PORT:-23000}"
  export IZENA_OTLP_HOST_PORT="${IZENA_OTLP_HOST_PORT:-24318}"
  export OTEL_EXPORTER_OTLP_ENDPOINT="http://127.0.0.1:${IZENA_OTLP_HOST_PORT}"
  export OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
  unset OTEL_EXPORTER_OTLP_TRACES_ENDPOINT OTEL_EXPORTER_OTLP_METRICS_ENDPOINT OTEL_EXPORTER_OTLP_LOGS_ENDPOINT
  unset OTEL_EXPORTER_OTLP_TRACES_PROTOCOL OTEL_EXPORTER_OTLP_METRICS_PROTOCOL OTEL_EXPORTER_OTLP_LOGS_PROTOCOL
  export OTEL_TRACES_EXPORTER=otlp OTEL_METRICS_EXPORTER=otlp OTEL_LOGS_EXPORTER=otlp
  export OTEL_METRIC_EXPORT_INTERVAL=10000
fi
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
  "oidc": {
    "issuer": "http://127.0.0.1:${IZENA_OIDC_HOST_PORT}/dex",
    "client_id": "example-fixture",
    "client_secret_file": "${IZENA_DEV_OIDC_SECRET_FILE}",
    "scopes": ["profile", "email", "groups"],
    "groups_claim": "groups"
  },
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
    },
    "group_search": {
      "base_dn": "ou=groups,dc=example,dc=test",
      "filter": "(objectClass=groupOfNames)",
      "name_attr": "cn",
      "user_matchers": [{ "user_attr": "DN", "group_attr": "member" }]
    }
  }
}
EOF

if [ -z "${IZENA_ENCRYPTION_KEY_FILE:-}" ]; then
  openssl rand -base64 32 >"${fixture_dir}/encryption-key"
  IZENA_ENCRYPTION_KEY_FILE="${fixture_dir}/encryption-key"
fi
IZENA_DEV_DISPOSABLE_ADMIN_PASSWORD=false
if [ -z "${IZENA_BOOTSTRAP_ADMIN_PASSWORD_FILE:-}" ]; then
  IZENA_BOOTSTRAP_ADMIN_PASSWORD_FILE="${fixture_dir}/admin-password"
  if [ -n "${IZENA_BOOTSTRAP_ADMIN_PASSWORD:-}" ]; then
    printf '%s\n' "${IZENA_BOOTSTRAP_ADMIN_PASSWORD}" >"${IZENA_BOOTSTRAP_ADMIN_PASSWORD_FILE}"
  else
    IZENA_DEV_DISPOSABLE_ADMIN_PASSWORD=true
    python3 - <<'PYTHON' >"${IZENA_BOOTSTRAP_ADMIN_PASSWORD_FILE}"
import os
import secrets
import string

minimum = int(os.environ.get("IZENA_PASSWORD_MIN_LENGTH", "12"))
maximum = int(os.environ.get("IZENA_PASSWORD_MAX_LENGTH", "72"))
length = min(max(48, minimum), maximum)
print("".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(length)))
PYTHON
  fi
fi
unset IZENA_BOOTSTRAP_ADMIN_PASSWORD

export IZENA_ENCRYPTION_KEY_FILE IZENA_BOOTSTRAP_ADMIN_PASSWORD_FILE IZENA_DEV_DISPOSABLE_ADMIN_PASSWORD
export IZENA_BOOTSTRAP_ADMIN_EMAIL="${IZENA_BOOTSTRAP_ADMIN_EMAIL:-admin@example.test}"
export IZENA_BOOTSTRAP_ADMIN_DISPLAY_NAME="${IZENA_BOOTSTRAP_ADMIN_DISPLAY_NAME:-Izena Administrator}"
export IZENA_BOOTSTRAP_ENVIRONMENT_NAME="${IZENA_BOOTSTRAP_ENVIRONMENT_NAME:-Default}"
if [ -z "${IZENA_BOOTSTRAP_SERVICE_ACCOUNT_SECRET_FILE:-}" ]; then
  openssl rand -hex 32 >"${fixture_dir}/service-account-secret"
  IZENA_BOOTSTRAP_SERVICE_ACCOUNT_SECRET_FILE="${fixture_dir}/service-account-secret"
fi
export IZENA_BOOTSTRAP_SERVICE_ACCOUNT_NAME="${IZENA_BOOTSTRAP_SERVICE_ACCOUNT_NAME:-development-seeder}"
export IZENA_BOOTSTRAP_SERVICE_ACCOUNT_SECRET_FILE

python3 -B dev/session/seed.py --register "$$" "${fixture_dir}"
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
"${process_compose}" --config "${project_root}/dev/process-compose.yaml" "$@" \
  --disable-dotenv --no-server --ordered-shutdown \
  --log-file "${fixture_dir}/supervisor.log" --tui="${DEV_TUI:-true}" <&0 &
supervisor_pid=$!
wait "${supervisor_pid}" || status=$?
supervisor_pid=
exit "${status}"
