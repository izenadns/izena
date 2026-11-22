create table servers (
    id uuid primary key,
    environment_id uuid not null,
    name text not null,
    discovered_daemon_type text,
    discovered_version text,
    last_test_status text,
    last_test_code text,
    last_tested_at timestamptz,
    created_at timestamptz not null,
    updated_at timestamptz not null,
    configuration_updated_at timestamptz not null default now(),
    provider_id text not null,
    target_key text not null,
    settings jsonb not null default '{}'::jsonb,
    encrypted_secrets jsonb not null default '{}'::jsonb,
    constraint servers_settings_object check (jsonb_typeof(settings) = 'object'),
    constraint servers_encrypted_secrets_object check (jsonb_typeof(encrypted_secrets) = 'object'),
    constraint servers_environment_id_fkey foreign key (environment_id)
        references environments (id) on delete restrict
);

create unique index servers_environment_name_key on servers (environment_id, name);

create index servers_provider_target_idx on servers (provider_id, target_key);
