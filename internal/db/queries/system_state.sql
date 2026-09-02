-- name: GetSystemState :one
select value
from izena.system_state
where key = $1;

-- name: UpsertSystemState :exec
insert into izena.system_state (key, value)
values ($1, $2)
on conflict (key) do update set value = excluded.value;
