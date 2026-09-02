-- name: CreatePDNSServer :one
insert into izena.pdns_servers (
    id, environment_id, name, base_url, server_id, api_key_version,
    api_key_nonce, api_key_ciphertext, ca_bundle_pem, discovered_daemon_type,
    discovered_version, last_test_status, last_test_code,
    last_tested_at, created_at, updated_at, configuration_updated_at
)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
returning id, environment_id, name, base_url, server_id, api_key_version,
    api_key_nonce, api_key_ciphertext, ca_bundle_pem, discovered_daemon_type,
    discovered_version, last_test_status, last_test_code,
    last_tested_at, created_at, updated_at, configuration_updated_at;

-- name: GetPDNSServerByID :one
select id, environment_id, name, base_url, server_id, api_key_version,
    api_key_nonce, api_key_ciphertext, ca_bundle_pem, discovered_daemon_type,
    discovered_version, last_test_status, last_test_code,
    last_tested_at, created_at, updated_at, configuration_updated_at
from izena.pdns_servers
where id = $1;

-- name: GetPDNSServerEnvironment :one
select environment_id from izena.pdns_servers where id = $1;

-- name: ListPDNSServerRegistrations :many
select registration.id, registration.environment_id
from izena.pdns_servers as source
join izena.pdns_servers as registration
  on registration.base_url = source.base_url and registration.server_id = source.server_id
where source.id = sqlc.arg(server_id) and source.environment_id = sqlc.arg(environment_id)
order by registration.id;

-- name: ListPDNSServersByEnvironment :many
select id, environment_id, name, base_url, server_id, api_key_version,
    api_key_nonce, api_key_ciphertext, ca_bundle_pem, discovered_daemon_type,
    discovered_version, last_test_status, last_test_code,
    last_tested_at, created_at, updated_at, configuration_updated_at
from izena.pdns_servers
where environment_id = $1
  and (sqlc.narg(server_ids)::uuid[] is null or id = any(sqlc.narg(server_ids)::uuid[]))
order by name asc, id asc
limit $2 offset $3;

-- name: ListPDNSServerHealthBatch :many
select id, environment_id, name, base_url, server_id, api_key_version,
    api_key_nonce, api_key_ciphertext, ca_bundle_pem, discovered_daemon_type,
    discovered_version, last_test_status, last_test_code,
    last_tested_at, created_at, updated_at, configuration_updated_at
from izena.pdns_servers
where id > $1
order by id asc
limit $2;

-- name: CountPDNSServersByEnvironment :one
select count(*)::bigint
from izena.pdns_servers
where environment_id = $1
  and (sqlc.narg(server_ids)::uuid[] is null or id = any(sqlc.narg(server_ids)::uuid[]));

-- name: UpdatePDNSServer :one
update izena.pdns_servers
set name = $3,
    api_key_version = $4,
    api_key_nonce = $5,
    api_key_ciphertext = $6,
    ca_bundle_pem = $7,
    discovered_daemon_type = null,
    discovered_version = null,
    last_test_status = null,
    last_test_code = null,
    last_tested_at = null,
    updated_at = $8,
    configuration_updated_at = $9
where id = $1 and environment_id = $2 and configuration_updated_at = $10 and updated_at = $11
returning id, environment_id, name, base_url, server_id, api_key_version,
    api_key_nonce, api_key_ciphertext, ca_bundle_pem, discovered_daemon_type,
    discovered_version, last_test_status, last_test_code,
    last_tested_at, created_at, updated_at, configuration_updated_at;

-- name: UpdatePDNSServerDiagnostics :one
update izena.pdns_servers
set discovered_daemon_type = $3,
    discovered_version = $4,
    last_test_status = $5,
    last_test_code = $6,
    last_tested_at = $7,
    updated_at = greatest(updated_at, $8)
where id = $1 and environment_id = $2 and configuration_updated_at = $9
  and (not sqlc.arg(match_last_tested_at)::boolean
       or last_tested_at is not distinct from sqlc.narg(expected_last_tested_at)::timestamptz)
returning id, environment_id, name, base_url, server_id, api_key_version,
    api_key_nonce, api_key_ciphertext, ca_bundle_pem, discovered_daemon_type,
    discovered_version, last_test_status, last_test_code,
    last_tested_at, created_at, updated_at, configuration_updated_at;

-- name: UpdatePDNSServerMetadata :one
with patch as (
    select sqlc.arg(ca_bundle_set)::boolean as ca_bundle_set,
           sqlc.narg(ca_bundle_pem)::text as ca_bundle_pem,
           sqlc.arg(updated_at)::timestamptz as updated_at
)
update izena.pdns_servers as server
set name = case when sqlc.arg(name_set)::boolean then sqlc.arg(name)::text else server.name end,
    ca_bundle_pem = case when patch.ca_bundle_set then patch.ca_bundle_pem else server.ca_bundle_pem end,
    (discovered_daemon_type, discovered_version, last_test_status, last_test_code,
     last_tested_at, configuration_updated_at) = (
        select case when changed then null else server.discovered_daemon_type end,
               case when changed then null else server.discovered_version end,
               case when changed then null else server.last_test_status end,
               case when changed then null else server.last_test_code end,
               case when changed then null else server.last_tested_at end,
               case when changed then patch.updated_at else server.configuration_updated_at end
        from (select
            (patch.ca_bundle_set and server.ca_bundle_pem is distinct from patch.ca_bundle_pem)
            as changed
        ) as connection
    ),
    updated_at = patch.updated_at
from patch
where server.id = sqlc.arg(id) and server.environment_id = sqlc.arg(environment_id)
returning server.id, server.environment_id, server.name, server.base_url, server.server_id, server.api_key_version,
    server.api_key_nonce, server.api_key_ciphertext, server.ca_bundle_pem, server.discovered_daemon_type,
    server.discovered_version, server.last_test_status, server.last_test_code,
    server.last_tested_at, server.created_at, server.updated_at, server.configuration_updated_at;

-- name: DeletePDNSServer :execrows
delete from izena.pdns_servers
where id = $1 and environment_id = $2;
