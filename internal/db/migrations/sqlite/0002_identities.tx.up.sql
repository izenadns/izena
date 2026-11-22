create table users (
    id uuid_text primary key not null,
    email text not null,
    normalized_email text not null,
    display_name text not null,
    status text not null,
    must_change_password boolean not null default false,
    created_at timestamp not null,
    updated_at timestamp not null,
    disabled_at timestamp,
    identity_provider text default 'local',
    identity_provider_kind text not null,
    upstream_key blob check (length(upstream_key) = 32),
    constraint users_status_check check (status in ('active', 'disabled', 'deleting')),
    constraint users_identity_provider_check check (
        (identity_provider is not null and length(identity_provider) between 1 and 2048)
        or (identity_provider is null and identity_provider_kind in ('oidc', 'ldap')
            and length(normalized_email) between 3 and 320)
    ),
    constraint users_identity_provider_kind_check check (identity_provider_kind in ('local', 'oidc', 'ldap'))
);

create unique index users_upstream_key_key on users (upstream_key);

create unique index users_local_normalized_email_key
    on users (normalized_email) WHERE identity_provider = 'local';

create unique index users_pending_provider_email_key
    on users (identity_provider_kind, normalized_email) WHERE identity_provider is null;

create table service_accounts (
    id uuid_text primary key not null,
    name text not null,
    status text not null,
    created_at timestamp not null,
    updated_at timestamp not null,
    disabled_at timestamp,
    description text not null default '',
    constraint service_accounts_status_check check (status in ('active', 'disabled', 'deleting'))
);

create unique index service_accounts_global_name_key
    on service_accounts (name);

create table groups (
    id uuid_text primary key not null,
    name text not null,
    description text not null default '',
    created_at timestamp not null,
    updated_at timestamp not null
);

create unique index groups_name_key on groups (name);

create table identity_provider_connectors (
    connector_id text primary key not null,
    provider_kind text not null check (provider_kind in ('oidc', 'ldap')),
    check (length(connector_id) between 1 and 2048)
);
