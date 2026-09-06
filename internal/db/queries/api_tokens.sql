-- name: CreateAPIToken :one
insert into izena.api_tokens (
    id, service_account_id, user_id, name, created_at, status, disabled_at, grants
)
values ($1, $2, $3, $4, $5, $6, $7, $8)
returning *;

-- name: PublishAPIToken :one
update izena.api_tokens set status = 'active'
where id = $1 and status = 'provisioning'
returning *;

-- name: GetAPITokenByID :one
select *
from izena.api_tokens
where id = $1;

-- name: GetServiceAccountTokenState :one
select account.status as account_status, token.status as token_status
from izena.api_tokens token
join izena.service_accounts account on account.id = token.service_account_id
where account.id = sqlc.arg(account_id) and token.id = sqlc.arg(token_id);

-- name: GetActiveAPIToken :one
select token.*
from izena.api_tokens token
left join izena.users owner on owner.id = token.user_id
left join izena.service_accounts account on account.id = token.service_account_id
where token.id = $1 and token.status = 'active'
  and ((owner.status = 'active' and not owner.must_change_password) or account.status = 'active');

-- name: DisableAPIToken :one
update izena.api_tokens
set status = 'disabled', disabled_at = coalesce(disabled_at, $2)
where id = $1 and status in ('active', 'disabled')
returning *;

-- name: EnableAPIToken :one
update izena.api_tokens
set status = 'active', disabled_at = null
where id = $1 and status in ('active', 'disabled')
returning *;

-- name: DeleteAPIToken :execrows
delete from izena.api_tokens where id = $1;

-- name: ListAPITokensByServiceAccount :many
select *
from izena.api_tokens
where service_account_id = $1
order by id;

-- name: ServiceAccountHasUsableCredential :one
select exists (
    select 1 from izena.api_tokens token
    where account.status = 'active' and token.service_account_id = account.id and token.status = 'active'
        and (sqlc.narg(excluded_id)::uuid is null or token.id <> sqlc.narg(excluded_id))
) as usable
from izena.service_accounts account
where account.id = sqlc.arg(account_id);

-- name: ListAPITokensByUser :many
select *
from izena.api_tokens
where user_id = $1
order by id;

-- name: ReplaceAPITokenGrants :one
update izena.api_tokens set grants = $2
where id = $1 and user_id is not null and status in ('active', 'disabled')
returning *;

-- name: BeginAPITokenRevocation :execrows
update izena.api_tokens set status = 'revoking', disabled_at = coalesce(disabled_at, $2)
where id = $1;
