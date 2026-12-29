create table users (
    id uuid_text primary key not null,
    email text not null,
    normalized_email text not null check (normalized_email <> ''),
    display_name text not null,
    status text not null,
    must_change_password boolean not null default false,
    created_at timestamp not null,
    updated_at timestamp not null,
    disabled_at timestamp,
    identity_provider text not null,
    upstream_key blob check (length(upstream_key) = 32),
    constraint users_status_check check (status in ('active', 'disabled', 'deleting')),
    constraint users_identity_provider_check check (identity_provider in ('local', 'oidc', 'ldap'))
);

create unique index users_upstream_key_key on users (upstream_key);

create unique index users_local_normalized_email_key
    on users (normalized_email) WHERE identity_provider = 'local';

create unique index users_pending_provider_email_key
    on users (identity_provider, normalized_email) WHERE identity_provider <> 'local' and upstream_key is null;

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
    directory_provider text not null default '',
    directory_group text not null default '',
    created_at timestamp not null,
    updated_at timestamp not null,
    constraint groups_directory_source_check check (directory_provider in ('', 'oidc', 'ldap') and (directory_provider = '') = (directory_group = ''))
);

create unique index groups_name_key on groups (name);

create unique index groups_directory_source_key
    on groups (directory_provider, directory_group)
    where directory_provider <> '';
