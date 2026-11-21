-- name: CreateServer :one
insert into izena.servers (
    id, environment_id, name, provider_id, target_key, settings, encrypted_secrets, discovered_daemon_type,
    discovered_version, last_test_status, last_test_code,
    last_tested_at, created_at, updated_at, configuration_updated_at
)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
returning *;

-- name: GetServerByID :one
select *
from izena.servers
where id = $1;

-- name: GetServerEnvironment :one
select environment_id from izena.servers where id = $1;

-- name: ListServerRegistrations :many
select registration.id, registration.environment_id
from izena.servers as source
join izena.servers as registration
  on registration.provider_id = source.provider_id and registration.target_key = source.target_key
where source.id = sqlc.arg(server_id) and source.environment_id = sqlc.arg(environment_id)
order by registration.id;

-- name: ListServersByEnvironment :many
select *
from izena.servers
where environment_id = $1
  and (sqlc.narg(server_ids)::uuid[] is null or id = any(sqlc.narg(server_ids)::uuid[]))
order by name asc, id asc
limit $2 offset $3;

-- name: ListServerHealthBatch :many
select *
from izena.servers
where id > $1
order by id asc
limit $2;

-- name: CountServersByEnvironment :one
select count(*)::bigint
from izena.servers
where environment_id = $1
  and (sqlc.narg(server_ids)::uuid[] is null or id = any(sqlc.narg(server_ids)::uuid[]));

-- name: UpdateServer :one
update izena.servers
set name = case when sqlc.arg(name_set)::boolean then $3 else name end,
    settings = $4,
    encrypted_secrets = $5,
    discovered_daemon_type = null,
    discovered_version = null,
    last_test_status = null,
    last_test_code = null,
    last_tested_at = null,
    updated_at = greatest(updated_at, $6),
    configuration_updated_at = $7
where id = $1 and environment_id = $2 and configuration_updated_at = $8
  and (not sqlc.arg(name_set)::boolean or updated_at = $9)
returning *;

-- name: UpdateServerDiagnostics :one
update izena.servers
set discovered_daemon_type = $3,
    discovered_version = $4,
    last_test_status = $5,
    last_test_code = $6,
    last_tested_at = $7,
    updated_at = greatest(updated_at, $8)
where id = $1 and environment_id = $2 and configuration_updated_at = $9
  and (not sqlc.arg(match_last_tested_at)::boolean
       or last_tested_at is not distinct from sqlc.narg(expected_last_tested_at)::timestamptz)
returning *;

-- name: UpdateServerName :one
update izena.servers
set name = $3, updated_at = greatest(updated_at, $4)
where id = $1 and environment_id = $2
returning *;

-- name: DeleteServer :execrows
delete from izena.servers
where id = $1 and environment_id = $2;
