-- name: GetBoundIdentityUser :one
select * from izena.users where upstream_key = $1;

-- name: ExternalUserExists :one
select exists (
    select 1 from izena.users
    where identity_provider = any(sqlc.arg(connector_ids)::text[]) and normalized_email = $1
);

-- name: RegisterIdentityProviderConnector :execrows
insert into izena.identity_provider_connectors (connector_id, provider_kind)
values ($1, $2)
on conflict (connector_id) do update set provider_kind = excluded.provider_kind
where izena.identity_provider_connectors.provider_kind = excluded.provider_kind;
