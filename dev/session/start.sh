#!/bin/sh
set -eu

project_root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$project_root"

# Keep the terminal on stdout and return the selection on fd 4.
exec 3>&1
selection=$(python3 -B dev/session/configure.py 4>&1 1>&3) || {
  status=$?
  [ "$status" -ne 130 ] || exit 0
  exit "$status"
}
exec 3>&-

echo "Preparing the development supervisor..."
process_compose=$(go tool -n process-compose)

compose() {
  docker compose --env-file /dev/null "$@"
}

# Keep the foreground terminal attached to Process Compose and forward signals
# to the active child before taking down its database. Save stdin before
# starting the background job since shells such as dash replace it with /dev/null.
run() {
  "$@" <&3 3<&- &
  child=$!
  status=0
  wait "$child" || status=$?
  child=
  return "$status"
} 3<&0

# shellcheck disable=SC2329  # Called by the EXIT trap.
cleanup() {
  status=$?
  trap '' INT TERM
  if [ -n "$child" ]; then
    kill -TERM "$child" 2>/dev/null || true
    wait "$child" 2>/dev/null || true
  fi
  if [ -n "$compose_project" ] && ! compose down --timeout 35 --volumes; then
    echo "Failed to remove fixtures for $compose_project" >&2
    if [ "$status" -eq 0 ]; then status=1; fi
  fi
  if [ "${seed_registered}" = true ]; then
    if ! python3 -B dev/session/seed.py --unregister "${fixture_dir}"; then
      echo "Failed to remove the development session descriptor" >&2
      if [ "$status" -eq 0 ]; then status=1; fi
    fi
  fi
  rm -rf "$fixture_dir"
  exit "$status"
}

# Only development accepts supplied application and telemetry settings.
unset MAKEFLAGS MFLAGS MAKEOVERRIDES GNUMAKEFLAGS
for key in $(env | LC_ALL=C sed -nE 's/^((COMPOSE_|PG)[A-Z0-9_]+)=.*/\1/p'); do
  unset "$key"
done
umask 077
mkdir -p .tmp
fixture_dir=$(mktemp -d ".tmp/izena-dev.XXXXXX")
child=
compose_project=
seed_registered=false
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
export COMPOSE_PROJECT_NAME="izena-dev-$$"
export COMPOSE_FILE="$project_root/dev/docker-compose.yaml"
export COMPOSE_PROFILES=
IZENA_POSTGRES_PASSWORD=${IZENA_POSTGRES_PASSWORD:-$(openssl rand -hex 24)}
IZENA_POSTGRES_ADMIN_PASSWORD=$(openssl rand -hex 24)
export IZENA_POSTGRES_PASSWORD IZENA_POSTGRES_ADMIN_PASSWORD IZENA_POSTGRES_DB=izena
IFS=: read -r database_engine DNS_PROVIDERS PDNS_VERSION TELEMETRY IZENA_DEV_REPLICAS IZENA_DEV_LOCAL_LOGIN \
  IZENA_HTTP_PORT IZENA_WEB_PORT IZENA_POSTGRES_HOST_PORT IZENA_OIDC_HOST_PORT IZENA_LDAP_HOST_PORT \
  IZENA_GRAFANA_HOST_PORT IZENA_OTLP_HOST_PORT IZENA_PDNS_HOST_PORT IZENA_PDNS_DNS_HOST_PORT \
  IZENA_PDNS_PRIMARY_HOST_PORT IZENA_PDNS_SECONDARY_HOST_PORT IZENA_PDNS_PEER_HOST_PORT IZENA_PDNS_EDGE_HOST_PORT <<EOF
$selection
EOF
export TELEMETRY DNS_PROVIDERS IZENA_DEV_REPLICAS IZENA_DEV_LOCAL_LOGIN IZENA_HTTP_PORT IZENA_WEB_PORT IZENA_POSTGRES_HOST_PORT
export IZENA_DEV_SESSION_DIR="$fixture_dir"
export IZENA_PUBLIC_URL="http://127.0.0.1:$IZENA_WEB_PORT"
export IZENA_OIDC_HOST_PORT IZENA_LDAP_HOST_PORT
export IZENA_DEV_DB_ENGINE="$database_engine"

set -- --namespace default
if [ "$IZENA_POSTGRES_HOST_PORT" -gt 0 ]; then
  COMPOSE_PROFILES=postgresql
  set -- "$@" --namespace postgresql
fi
if [ "$IZENA_OIDC_HOST_PORT" -gt 0 ]; then
  COMPOSE_PROFILES="${COMPOSE_PROFILES:+$COMPOSE_PROFILES,}identity"
  set -- "$@" --namespace identity
fi
if [ "$IZENA_DEV_REPLICAS" -gt 1 ]; then
  # Only the validated count belongs in the supervisor's numeric replicas field.
  printf 'processes:\n  api:\n    replicas: %s\n' "$IZENA_DEV_REPLICAS" >"$fixture_dir/replicas.yaml"
  set -- "$@" --config "$fixture_dir/replicas.yaml"
  export IZENA_LOG_LEVEL="${IZENA_LOG_LEVEL:-debug}"
fi
case ",${DNS_PROVIDERS}," in
  *,powerdns,*)
    COMPOSE_PROFILES="${COMPOSE_PROFILES:+$COMPOSE_PROFILES,}powerdns"
    set -- "$@" --namespace powerdns
    PDNS_VERSION=${PDNS_VERSION:-5.0}
    IZENA_PDNS_IMAGE=$("${project_root}/dev/pdns-image.sh" "${PDNS_VERSION}")
    export PDNS_VERSION IZENA_PDNS_IMAGE
    export IZENA_PDNS_HOST_PORT IZENA_PDNS_DNS_HOST_PORT IZENA_PDNS_PRIMARY_HOST_PORT
    export IZENA_PDNS_SECONDARY_HOST_PORT IZENA_PDNS_PEER_HOST_PORT IZENA_PDNS_EDGE_HOST_PORT
    export IZENA_DEV_DISPOSABLE_PDNS_KEY=false
    if [ -z "${IZENA_PDNS_API_KEY:-}" ]; then
      IZENA_PDNS_API_KEY=$(openssl rand -hex 24)
      export IZENA_PDNS_API_KEY IZENA_DEV_DISPOSABLE_PDNS_KEY=true
    fi
    export IZENA_PDNS_DB_PASSWORD="$(openssl rand -hex 24)"
    export IZENA_PDNS_PRIMARY_IP="${IZENA_PDNS_PRIMARY_IP:-10.253.0.10}"
    export IZENA_PDNS_SECONDARY_IP="${IZENA_PDNS_SECONDARY_IP:-10.253.0.11}"
    export IZENA_PDNS_URL="http://127.0.0.1:$IZENA_PDNS_HOST_PORT"
    export IZENA_PDNS_PEER_URL="http://127.0.0.1:$IZENA_PDNS_PEER_HOST_PORT"
    export IZENA_PDNS_PRIMARY_URL="http://127.0.0.1:$IZENA_PDNS_PRIMARY_HOST_PORT"
    export IZENA_PDNS_EDGE_URL="http://127.0.0.1:$IZENA_PDNS_EDGE_HOST_PORT"
    export IZENA_PDNS_SECONDARY_URL="http://127.0.0.1:$IZENA_PDNS_SECONDARY_HOST_PORT"
    ;;
esac
if [ "$TELEMETRY" = lgtm ]; then
  COMPOSE_PROFILES="${COMPOSE_PROFILES:+$COMPOSE_PROFILES,}lgtm"
  set -- "$@" --namespace telemetry
  export IZENA_GRAFANA_HOST_PORT IZENA_OTLP_HOST_PORT
  export OTEL_EXPORTER_OTLP_ENDPOINT="http://127.0.0.1:$IZENA_OTLP_HOST_PORT"
  export OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
  unset OTEL_EXPORTER_OTLP_TRACES_ENDPOINT OTEL_EXPORTER_OTLP_METRICS_ENDPOINT OTEL_EXPORTER_OTLP_LOGS_ENDPOINT
  unset OTEL_EXPORTER_OTLP_TRACES_PROTOCOL OTEL_EXPORTER_OTLP_METRICS_PROTOCOL OTEL_EXPORTER_OTLP_LOGS_PROTOCOL
  unset OTEL_EXPORTER_OTLP_HEADERS OTEL_EXPORTER_OTLP_TRACES_HEADERS OTEL_EXPORTER_OTLP_METRICS_HEADERS OTEL_EXPORTER_OTLP_LOGS_HEADERS
  export OTEL_TRACES_EXPORTER=otlp OTEL_METRICS_EXPORTER=otlp OTEL_LOGS_EXPORTER=otlp
  export OTEL_METRIC_EXPORT_INTERVAL=10000
fi

bootstrap_files() {
  IZENA_DEV_DISPOSABLE_ADMIN_PASSWORD=false
  if [ -z "${IZENA_ENCRYPTION_KEY_FILE:-}" ]; then
    if [ -n "${IZENA_DATABASE_URL:-}" ]; then
      echo "Set IZENA_ENCRYPTION_KEY_FILE for the supplied database" >&2
      return 1
    fi
    IZENA_ENCRYPTION_KEY_FILE="${PWD}/${fixture_dir}/encryption-key"
    openssl rand -base64 32 >"$IZENA_ENCRYPTION_KEY_FILE"
  fi
  export IZENA_ENCRYPTION_KEY_FILE IZENA_DEV_DISPOSABLE_ADMIN_PASSWORD

  if [ -z "${IZENA_BOOTSTRAP_ADMIN_PASSWORD_FILE:-}" ]; then
    if [ -n "${IZENA_BOOTSTRAP_ADMIN_PASSWORD:-}" ]; then
      IZENA_BOOTSTRAP_ADMIN_PASSWORD_FILE="${PWD}/${fixture_dir}/admin-password"
      printf '%s\n' "$IZENA_BOOTSTRAP_ADMIN_PASSWORD" >"$IZENA_BOOTSTRAP_ADMIN_PASSWORD_FILE"
    elif [ -z "${IZENA_DATABASE_URL:-}" ] && [ "$IZENA_DEV_LOCAL_LOGIN" = true ]; then
      IZENA_BOOTSTRAP_ADMIN_PASSWORD_FILE="${PWD}/${fixture_dir}/admin-password"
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

  if [ -n "${IZENA_BOOTSTRAP_ADMIN_PASSWORD_FILE:-}" ]; then
    export IZENA_BOOTSTRAP_ADMIN_PASSWORD_FILE
    export IZENA_BOOTSTRAP_ADMIN_EMAIL="${IZENA_BOOTSTRAP_ADMIN_EMAIL:-admin@example.test}"
    export IZENA_BOOTSTRAP_ADMIN_DISPLAY_NAME="${IZENA_BOOTSTRAP_ADMIN_DISPLAY_NAME:-Izena Administrator}"
  fi
}

# Read these disposable credentials only after both providers report healthy.
# Files stay in the private session directory and never enter a command line.
identity_provider_files() {
  if [ -n "${IZENA_DATABASE_URL:-}" ] || [ -n "${IZENA_IDENTITY_PROVIDERS_FILE:-}" ]; then
    echo "Disposable identity providers require a new local database and no provider file" >&2
    return 1
  fi
  provider_dir="$PWD/$fixture_dir"
  compose exec -T idpf-ldap cat /etc/ldap/certs/fixture.crt >"$provider_dir/ldap-fixture-ca.crt"
  compose exec -T idpf-oidc sed -n \
    '/^[[:space:]]*secret:/ { s/^[[:space:]]*secret:[[:space:]]*//; p; q; }' \
    /tmp/identity-provider-fixtures.yaml >"$provider_dir/oidc-client-secret"
  compose exec -T idpf-ldap sed -n \
    '/^rootpw[[:space:]]/ { s/^rootpw[[:space:]]*//; p; q; }' \
    /etc/ldap/slapd.conf >"$provider_dir/ldap-bind-password"
  for file in ldap-fixture-ca.crt oidc-client-secret ldap-bind-password; do
    if [ ! -s "$provider_dir/$file" ]; then
      echo "Identity provider fixture file unavailable: $file" >&2
      return 1
    fi
  done

  export IZENA_IDENTITY_PROVIDERS_FILE="$provider_dir/identity-providers.json"
  python3 - <<'PYTHON' >"$IZENA_IDENTITY_PROVIDERS_FILE"
import json
import os
from pathlib import Path

directory = Path(os.environ["IZENA_IDENTITY_PROVIDERS_FILE"]).parent
print(json.dumps({
    "oidc": {
        "issuer": f"http://127.0.0.1:{os.environ['IZENA_OIDC_HOST_PORT']}/dex",
        "client_id": "example-fixture",
        "client_secret_file": str(directory / "oidc-client-secret"),
        "scopes": ["profile", "email", "groups"],
        "groups_claim": "groups",
    },
    "ldap": {
        "host": f"127.0.0.1:{os.environ['IZENA_LDAP_HOST_PORT']}",
        "root_ca_file": str(directory / "ldap-fixture-ca.crt"),
        "bind_dn": "cn=admin,dc=example,dc=test",
        "bind_password_file": str(directory / "ldap-bind-password"),
        "user_search": {
            "base_dn": "ou=people,dc=example,dc=test",
            "id_attr": "uid",
            "email_attr": "mail",
            "name_attr": "cn",
        },
        "group_search": {
            "base_dn": "ou=groups,dc=example,dc=test",
            "filter": "(objectClass=groupOfNames)",
            "name_attr": "cn",
            "user_matchers": [{"user_attr": "DN", "group_attr": "member"}],
        },
    },
}))
PYTHON
}

bootstrap_files
export IZENA_BOOTSTRAP_ENVIRONMENT_NAME="${IZENA_BOOTSTRAP_ENVIRONMENT_NAME:-Default}"
if [ -z "${IZENA_DATABASE_URL:-}" ] && [ -z "${IZENA_BOOTSTRAP_SERVICE_ACCOUNT_SECRET_FILE:-}" ]; then
  openssl rand -hex 32 >"$PWD/$fixture_dir/service-account-secret"
  export IZENA_BOOTSTRAP_SERVICE_ACCOUNT_SECRET_FILE="$PWD/$fixture_dir/service-account-secret"
  python3 -B dev/session/seed.py --register "$$" "${fixture_dir}"
  seed_registered=true
fi
if [ -n "${IZENA_BOOTSTRAP_SERVICE_ACCOUNT_SECRET_FILE:-}" ]; then
  export IZENA_BOOTSTRAP_SERVICE_ACCOUNT_NAME="${IZENA_BOOTSTRAP_SERVICE_ACCOUNT_NAME:-development-seeder}"
fi

case ",${DNS_PROVIDERS}," in
  *,powerdns,*)
    # Initialize the shared native store with the selected PowerDNS version's schema.
    compose_project=$COMPOSE_PROJECT_NAME
    run docker compose --env-file /dev/null up -d --wait --wait-timeout 90 pdns-store
    docker run --rm --network none --platform linux/amd64 --entrypoint cat "${IZENA_PDNS_IMAGE}" \
      /usr/local/share/doc/pdns/schema.pgsql.sql >"${fixture_dir}/pdns.sql"
    compose exec -T pdns-store psql -v ON_ERROR_STOP=1 -q -U pdns -d pdns <"${fixture_dir}/pdns.sql"
    ;;
esac

if [ -n "$COMPOSE_PROFILES" ]; then
  compose_project=$COMPOSE_PROJECT_NAME
  run docker compose --env-file /dev/null up -d --wait --wait-timeout 150
fi
if [ "$IZENA_OIDC_HOST_PORT" -gt 0 ]; then
  identity_provider_files
fi
if [ "$IZENA_POSTGRES_HOST_PORT" -gt 0 ]; then
  encoded=$(python3 -c 'import os, urllib.parse; print(urllib.parse.quote(os.environ["IZENA_POSTGRES_PASSWORD"], safe=""))')
  IZENA_DATABASE_URL="postgres://izena:$encoded@127.0.0.1:$IZENA_POSTGRES_HOST_PORT/izena?sslmode=disable"
elif [ -z "${IZENA_DATABASE_URL:-}" ]; then
  IZENA_DATABASE_URL=$(python3 -c 'import pathlib, sys; print(pathlib.Path(sys.argv[1]).resolve().as_uri())' "$fixture_dir/database")
fi
export IZENA_DATABASE_URL
export IZENA_DEV_MODE=true
export IZENA_LOG_FORMAT="${IZENA_LOG_FORMAT:-text}"
export IZENA_LOG_SOURCE="${IZENA_LOG_SOURCE:-true}"
export IZENA_DEV_API_URL="http://127.0.0.1:$IZENA_HTTP_PORT"

run "$process_compose" --config "$project_root/dev/process-compose.yaml" "$@" \
  --disable-dotenv --no-server --ordered-shutdown \
  --log-file "$fixture_dir/supervisor.log" --tui="${DEV_TUI:-true}"
