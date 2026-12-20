#!/bin/sh
set -eu

export CGO_ENABLED=0
project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$project_root"

DB_ENGINE=${DB_ENGINE:-postgresql}
# Run only against the disposable fixtures from this invocation.
unset MAKEFLAGS MFLAGS MAKEOVERRIDES GNUMAKEFLAGS
for key in $(env | LC_ALL=C sed -nE 's/^((IZENA_|OTEL_|COMPOSE_|PG)[A-Z0-9_]+)=.*/\1/p'); do
  unset "$key"
done
umask 077
fixture=$(openssl rand -hex 12)
export COMPOSE_PROJECT_NAME="izena-integration-$fixture"
export COMPOSE_FILE="$project_root/dev/docker-compose.yaml"
export COMPOSE_PROFILES=
if [ "$DB_ENGINE" = postgresql ]; then
  COMPOSE_PROFILES=postgresql
  IZENA_POSTGRES_PASSWORD=$(openssl rand -hex 24)
  IZENA_POSTGRES_ADMIN_PASSWORD=$(openssl rand -hex 24)
  export IZENA_POSTGRES_PASSWORD IZENA_POSTGRES_ADMIN_PASSWORD IZENA_POSTGRES_HOST_PORT=0
  export IZENA_POSTGRES_DB="izena_$fixture" IZENA_TEST_DB="izena_$fixture"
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

if [ "$DB_ENGINE" = postgresql ]; then
  run docker compose --env-file /dev/null up -d --wait --wait-timeout 90
  postgres_address=$(compose port postgres 5432)
  case "$postgres_address" in
    127.0.0.1:[1-9]*) ;;
    *) echo "No loopback listener published for postgres" >&2; exit 1 ;;
  esac
  IZENA_TEST_DATABASE_URL="postgres://izena:$IZENA_POSTGRES_PASSWORD@$postgres_address/$IZENA_TEST_DB?sslmode=disable"
  # Full application bootstrap owns its administrator and installation key.
  compose exec -T postgres createdb -U postgres --owner izena replicas
  export IZENA_TEST_REPLICA_DATABASE_URL="postgres://izena:$IZENA_POSTGRES_PASSWORD@$postgres_address/replicas?sslmode=disable"
  compose exec -T postgres createdb -U postgres --owner izena bootstrap
  export IZENA_TEST_BOOTSTRAP_DATABASE_URL="postgres://izena:$IZENA_POSTGRES_PASSWORD@$postgres_address/bootstrap?sslmode=disable"
else
  IZENA_TEST_DATABASE_URL=$(python3 -B - "$DB_ENGINE" "$fixture_dir/database" <<'PYTHON'
import sys
from pathlib import Path
sys.path.insert(0, "dev/session")
from product import DATABASES

if sys.argv[1] not in DATABASES:
    sys.exit("DB_ENGINE must be " + " or ".join(DATABASES))
print(Path(sys.argv[2]).resolve().as_uri())
PYTHON
  )
  export IZENA_TEST_BOOTSTRAP_DATABASE_URL="${IZENA_TEST_DATABASE_URL}-bootstrap"
fi
export IZENA_TEST_DATABASE_URL
unset DB_ENGINE

# Serialize packages sharing the disposable database.
run env -u IZENA_POSTGRES_ADMIN_PASSWORD -u IZENA_POSTGRES_PASSWORD \
  go test -count=1 -p 1 -tags=integration ./cmd/... ./internal/...
