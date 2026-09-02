-- Global identity operations. Environment authorization is represented by
-- OpenFGA tuples, not by a foreign key on the identity record.
-- name: CreateGlobalServiceAccount :one
insert into izena.service_accounts (
    id, name, description, status, created_at, updated_at, disabled_at
)
values ($1, $2, $3, $4, $5, $6, $7)
returning id, name, status, created_at, updated_at, disabled_at, description;

-- name: GetGlobalServiceAccountByID :one
select id, name, status, created_at, updated_at, disabled_at, description
from izena.service_accounts
where id = $1;

-- name: ListGlobalServiceAccounts :many
select id, name, status, created_at, updated_at, disabled_at, description
from izena.service_accounts
where ($1 = '' or strpos(lower(name), lower($1::text)) > 0 or strpos(lower(description), lower($1::text)) > 0)
order by created_at desc, id desc
limit $2 offset $3;

-- name: CountGlobalServiceAccounts :one
select count(*)::bigint
from izena.service_accounts
where ($1 = '' or strpos(lower(name), lower($1::text)) > 0 or strpos(lower(description), lower($1::text)) > 0);

-- name: UpdateGlobalServiceAccount :one
update izena.service_accounts
set name = $2, description = $3, updated_at = $4
where id = $1
returning id, name, status, created_at, updated_at, disabled_at, description;

-- name: SetGlobalServiceAccountStatus :one
with account as (
    update izena.service_accounts as existing
    set status = $2, disabled_at = $3, updated_at = $4
    where existing.id = $1 and (existing.status <> 'deleting' or $2 = 'deleting')
    returning existing.id, existing.name, existing.status, existing.created_at,
        existing.updated_at, existing.disabled_at, existing.description
), disabled_tokens as (
    update izena.api_tokens as token
    set status = 'disabled', disabled_at = account.disabled_at
    from account
    where account.status in ('disabled', 'deleting') and token.service_account_id = account.id
        and token.status = 'active'
)
select id, name, status, created_at, updated_at, disabled_at, description from account;

-- name: DeleteGlobalServiceAccount :execrows
delete from izena.service_accounts
where id = $1;
