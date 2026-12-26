create table servers (
    id uuid_text primary key not null,
    environment_id uuid_text not null,
    name text not null,
    discovered_daemon_type text,
    discovered_version text,
    last_test_status text,
    last_test_code text,
    last_tested_at timestamp,
    created_at timestamp not null,
    updated_at timestamp not null,
    configuration_updated_at timestamp not null default (unixepoch() * 1000000),
    provider_id text not null,
    target_key text not null,
    settings json_text not null default '{}',
    encrypted_secrets json_text not null default '{}',
    -- Endpoint settings and encrypted fields stay with the registration.
    members json_text,
    invalid_binding boolean not null default false,
    storage_confirmed boolean not null default false,
    constraint servers_settings_object check (json_type(settings) = 'object'),
    constraint servers_encrypted_secrets_object check (json_type(encrypted_secrets) = 'object'),
    constraint servers_environment_id_fkey foreign key (environment_id)
        references environments (id) on delete restrict
);

create unique index servers_environment_name_key on servers (environment_id, name);

create index servers_provider_target_idx on servers (provider_id, target_key);

-- Keep a removed route associated with its store while it is still managed.
create table storage_bindings (
    provider_id text not null,
    endpoint_key text not null,
    target_key text not null,
    primary key (provider_id, endpoint_key)
);

-- A transfer address has one meaning throughout an environment.
create table transfer_listeners (
    environment_id uuid_text not null references environments(id) on delete cascade,
    server_id uuid_text not null references servers(id) on delete cascade,
    address text not null,
    primary key (environment_id, address)
);

create index transfer_listeners_server_idx on transfer_listeners (server_id);
