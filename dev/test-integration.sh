#!/bin/sh
set -eu

export CGO_ENABLED=0
project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$project_root"

provider=${PROVIDER:-generic}
case "$provider" in
  generic|powerdns|cloudflare) ;;
  *) echo "Unknown integration provider: $provider" >&2; exit 2 ;;
esac
if [ "$provider" != powerdns ] && [ -n "${PROVIDER_VERSION:-}" ]; then
  echo "$provider integration does not select a provider version" >&2
  exit 2
fi
if [ "$provider" = cloudflare ]; then
  exec go test -count=1 -tags=integration,cloudflare ./cmd/izena -run '^TestCloudflareApplication$' -v
fi

DB_ENGINE=${DB_ENGINE:-postgresql}
case "$DB_ENGINE" in
  postgresql|sqlite) ;;
  *) echo 'DB_ENGINE must be postgresql or sqlite' >&2; exit 2 ;;
esac
COMPOSE_PROJECT_NAME="izena-integration-$$-$(openssl rand -hex 6)"
export COMPOSE_PROJECT_NAME
export COMPOSE_FILE="$project_root/dev/docker-compose.yaml"
export COMPOSE_PROFILES=
unset IZENA_TEST_DATABASE_URL IZENA_TEST_REPLICA_DATABASE_URL IZENA_POSTGRES_PASSWORD
if [ "$DB_ENGINE" = postgresql ]; then
  COMPOSE_PROFILES=postgresql
  IZENA_POSTGRES_PASSWORD=$(openssl rand -hex 24)
  export IZENA_POSTGRES_PASSWORD IZENA_POSTGRES_HOST_PORT=0
fi

if [ "$provider" = powerdns ]; then
  COMPOSE_PROFILES="${COMPOSE_PROFILES:+$COMPOSE_PROFILES,}powerdns"
  PDNS_VERSION=${PROVIDER_VERSION:-5.0}
  IZENA_PDNS_IMAGE=$(./dev/pdns-image.sh "$PDNS_VERSION")
  IZENA_PDNS_API_KEY=$(openssl rand -hex 24)
  export IZENA_PDNS_IMAGE IZENA_PDNS_API_KEY
  # Docker assigns available loopback ports so tests can run alongside make dev.
  export IZENA_PDNS_HOST_PORT=0 IZENA_PDNS_PRIMARY_HOST_PORT=0
  export IZENA_PDNS_SECONDARY_HOST_PORT=0 IZENA_PDNS_DNS_HOST_PORT=0
fi

compose() {
  docker compose --env-file /dev/null "$@"
}

fixture_dir=$(mktemp -d "${TMPDIR:-/tmp}/izena-integration.XXXXXX")
child=
cleanup() {
  status=$?
  trap '' INT TERM
  if [ -n "$child" ]; then
    kill -TERM "$child" 2>/dev/null || true
    wait "$child" 2>/dev/null || true
  fi
  if [ -n "$COMPOSE_PROFILES" ] && ! compose down --volumes; then
    echo "Failed to remove integration fixtures for $COMPOSE_PROJECT_NAME" >&2
    if [ "$status" -eq 0 ]; then status=1; fi
  fi
  rm -rf "$fixture_dir"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

run() {
  "$@" &
  child=$!
  status=0
  wait "$child" || status=$?
  child=
  return "$status"
}

if [ "$provider" = powerdns ]; then
  # The zone transfer tests need stable addresses within the project's network.
  printf 'Starting %s integration fixtures with PowerDNS %s\n' "$DB_ENGINE" "$PDNS_VERSION"
  attempt=1
  while :; do
    octet=$(openssl rand -hex 1)
    prefix="10.253.$((0x$octet))"
    export IZENA_COMPOSE_SUBNET="$prefix.0/24"
    export IZENA_PDNS_PRIMARY_IP="$prefix.10" IZENA_PDNS_SECONDARY_IP="$prefix.11"
    export IZENA_PDNS_ALLOW_FROM="127.0.0.1,$IZENA_COMPOSE_SUBNET"
    if run docker compose --env-file /dev/null up -d --wait --wait-timeout 90 >"$fixture_dir/start.log" 2>&1; then
      break
    fi
    cat "$fixture_dir/start.log" >&2
    if [ "$attempt" -ge 4 ] || ! grep -Fq 'Pool overlaps' "$fixture_dir/start.log"; then
      exit 1
    fi
    compose down --volumes
    attempt=$((attempt + 1))
  done
elif [ "$DB_ENGINE" = postgresql ]; then
  run docker compose --env-file /dev/null up -d --wait --wait-timeout 90
fi

published_address() {
  address=$(compose port "$1" "$2") || return
  case "$address" in
    127.0.0.1:[1-9]*) printf '%s\n' "$address" ;;
    *) echo "No loopback listener published for $1" >&2; return 1 ;;
  esac
}

if [ "$provider" = powerdns ]; then
  pdns_address=$(published_address pdns 8081)
  primary_address=$(published_address pdns-primary 8081)
  secondary_address=$(published_address pdns-secondary 8081)
  export IZENA_PDNS_URL="http://$pdns_address"
  export IZENA_PDNS_PRIMARY_URL="http://$primary_address"
  export IZENA_PDNS_SECONDARY_URL="http://$secondary_address"
fi
if [ "$DB_ENGINE" = postgresql ]; then
  postgres_address=$(published_address postgres 5432)
  IZENA_TEST_DATABASE_URL="postgres://izena:$IZENA_POSTGRES_PASSWORD@$postgres_address/izena?sslmode=disable"
  if [ "$provider" = generic ]; then
    # Full application bootstrap owns its administrator and installation key.
    compose exec -T postgres createdb -U izena replicas
    export IZENA_TEST_REPLICA_DATABASE_URL="postgres://izena:$IZENA_POSTGRES_PASSWORD@$postgres_address/replicas?sslmode=disable"
  fi
else
  IZENA_TEST_DATABASE_URL=$(python3 -c 'import pathlib, sys; print(pathlib.Path(sys.argv[1]).resolve().as_uri())' "$fixture_dir/database")
fi
export IZENA_TEST_DATABASE_URL
unset DB_ENGINE

# Serialize packages that share these fixtures and execute against fresh data.
if [ "$provider" = powerdns ]; then
  run go test -count=1 -p 1 -tags=integration,powerdns ./cmd/izena ./internal/dns -run '^TestPowerDNS'
else
  run go test -count=1 -p 1 -tags=integration ./cmd/... ./internal/...
fi
