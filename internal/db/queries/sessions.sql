-- name: CreateSession :execrows
insert into izena.sessions (token_hash, user_id, csrf_secret, expires_at, dex_session_id, browser_flow_hash)
select sqlc.arg(token_hash), u.id, sqlc.arg(csrf_secret), sqlc.arg(expires_at),
       sqlc.arg(dex_session_id), sqlc.arg(browser_flow_hash)
from izena.users u
where u.id = sqlc.arg(user_id) and u.status = 'active';

-- name: GetSessionByTokenHash :one
select s.csrf_secret, s.dex_session_id, s.browser_flow_hash, sqlc.embed(u) from izena.sessions s
join izena.users u on u.id = s.user_id
where s.token_hash = $1 and u.status = 'active';

-- name: DeleteUserSessions :exec
delete from izena.sessions where user_id = $1;

-- name: DeleteExpiredSessions :execrows
with expired as (
    select s.token_hash from izena.sessions s
    where s.expires_at <= $1
    order by s.expires_at
    limit $2
    for update skip locked
)
delete from izena.sessions where token_hash in (select token_hash from expired);
