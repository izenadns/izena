-- name: CreateGroup :one
insert into izena.groups (id, name, description, created_at, updated_at)
values ($1, $2, $3, $4, $5)
returning id, name, description, created_at, updated_at;

-- name: GetGroupByID :one
select id, name, description, created_at, updated_at
from izena.groups
where id = $1;

-- name: ListGroups :many
select id, name, description, created_at, updated_at
from izena.groups
where ($1 = '' or strpos(lower(name), lower($1::text)) > 0 or strpos(lower(description), lower($1::text)) > 0)
order by created_at desc, id desc
limit $2 offset $3;

-- name: CountGroups :one
select count(*)::bigint
from izena.groups
where ($1 = '' or strpos(lower(name), lower($1::text)) > 0 or strpos(lower(description), lower($1::text)) > 0);

-- name: UpdateGroup :one
update izena.groups
set name = $2, description = $3, updated_at = $4
where id = $1
returning id, name, description, created_at, updated_at;

-- name: DeleteGroup :execrows
delete from izena.groups where id = $1;
