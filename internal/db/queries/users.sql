-- name: CreateUser :one
insert into izena.users (
    id,
    email,
    normalized_email,
    display_name,
    status,
    must_change_password,
    created_at,
    updated_at,
    disabled_at,
    identity_provider,
    identity_provider_kind,
    upstream_key
)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
returning *;

-- name: GetUserByID :one
select *
from izena.users
where id = $1;

-- name: GetUsersByIDs :many
select *
from izena.users
where id = any(sqlc.arg(user_ids)::uuid[]);

-- name: CountUsers :one
select count(*)::bigint
from izena.users;

-- name: CountUsersBySearch :one
select count(*)::bigint
from izena.users
where ($1 = ''
   or strpos(lower(email), lower($1::text)) > 0
   or strpos(lower(normalized_email), lower($1::text)) > 0
   or strpos(lower(display_name), lower($1::text)) > 0)
  and ($2 = '' or status = $2);

-- name: ListUsers :many
select *
from izena.users
where ($1 = ''
   or strpos(lower(email), lower($1::text)) > 0
   or strpos(lower(normalized_email), lower($1::text)) > 0
   or strpos(lower(display_name), lower($1::text)) > 0)
  and ($2 = '' or status = $2)
order by created_at desc, id desc
limit $3 offset $4;

-- name: SetUserMustChangePassword :execrows
update izena.users
set must_change_password = $2,
    updated_at = $3
where id = $1;

-- name: GetPendingExternalUser :one
select *
from izena.users
where identity_provider is null and identity_provider_kind = $1 and normalized_email = $2;

-- name: BindUserIdentityProvider :one
update izena.users
set identity_provider = $2,
    upstream_key = $3,
    email = $4,
    normalized_email = $5,
    display_name = $6,
    updated_at = $7
where id = $1 and identity_provider is null
returning *;

-- name: UpdateExternalUserProfile :one
update izena.users
set email = $2,
    normalized_email = $3,
    display_name = $4,
    updated_at = $5
where id = $1 and identity_provider <> 'local'
returning *;

-- name: SetLocalUserDisplayName :one
update izena.users
set display_name = $2,
    updated_at = $3
where id = $1 and identity_provider = 'local'
returning *;

-- name: SetUserStatus :one
with updated_user as (
    update izena.users as u
    set status = $2, disabled_at = $3, updated_at = $4
    where u.id = $1 and (u.status <> 'deleting' or $2 = 'deleting')
    returning u.*
), disabled_tokens as (
    update izena.api_tokens token
    set status = 'disabled', disabled_at = updated_user.disabled_at
    from updated_user
    where updated_user.status in ('disabled', 'deleting')
      and token.user_id = updated_user.id and token.status = 'active'
)
select *
from updated_user;

-- name: DeleteUser :execrows
delete from izena.users
where id = $1;
