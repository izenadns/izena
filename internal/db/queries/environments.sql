-- name: CreateEnvironment :one
insert into izena.environments (id, name, created_at, updated_at)
values ($1, $2, $3, $4)
on conflict (id) do nothing
returning id, name, created_at, updated_at;

-- name: GetEnvironmentByID :one
select id, name, created_at, updated_at
from izena.environments
where id = $1;

-- name: ListEnvironments :many
select id, name, created_at, updated_at
from izena.environments
where (sqlc.narg(environment_ids)::uuid[] is null or id = any(sqlc.narg(environment_ids)::uuid[]))
  and strpos(lower(name), lower(sqlc.arg(search)::text)) > 0
order by id
limit $1 offset $2;

-- name: CountVisibleEnvironments :one
select count(*) from izena.environments
where (sqlc.narg(environment_ids)::uuid[] is null or id = any(sqlc.narg(environment_ids)::uuid[]))
  and strpos(lower(name), lower(sqlc.arg(search)::text)) > 0;

-- name: CountEnvironments :one
select count(*) from izena.environments;

-- name: UpdateEnvironment :one
update izena.environments
set name = $2, updated_at = $3
where id = $1
returning id, name, created_at, updated_at;

-- name: DeleteEnvironment :execrows
delete from izena.environments where id = $1;

-- name: EnvironmentHasServers :one
select exists (
    select 1 from izena.pdns_servers where environment_id = $1
);
