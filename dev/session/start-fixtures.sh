# Sourced by start.sh so the fixtures share its Compose project and cleanup.
IFS=: read -r DNS_PROVIDERS PDNS_VERSION IZENA_PDNS_HOST_PORT IZENA_PDNS_DNS_HOST_PORT \
  IZENA_PDNS_PRIMARY_HOST_PORT IZENA_PDNS_SECONDARY_HOST_PORT IZENA_PDNS_PEER_HOST_PORT IZENA_PDNS_EDGE_HOST_PORT <<EOF
$fixture_options
EOF
export DNS_PROVIDERS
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
    # Initialize the shared native store with the selected PowerDNS version's schema.
    compose_project=$COMPOSE_PROJECT_NAME
    run docker compose --env-file /dev/null up -d --wait --wait-timeout 90 pdns-store
    docker run --rm --network none --platform linux/amd64 --entrypoint cat "${IZENA_PDNS_IMAGE}" \
      /usr/local/share/doc/pdns/schema.pgsql.sql >"${fixture_dir}/pdns.sql"
    compose exec -T pdns-store psql -v ON_ERROR_STOP=1 -q -U pdns -d pdns <"${fixture_dir}/pdns.sql"
    ;;
esac
