create table izena.pdns_servers (
    id uuid primary key,
    environment_id uuid not null,
    name text not null,
    base_url text not null,
    server_id text not null default 'localhost',
    api_key_version smallint not null,
    api_key_nonce bytea not null,
    api_key_ciphertext bytea not null,
    ca_bundle_pem text,
    discovered_daemon_type text,
    discovered_version text,
    last_test_status text,
    last_test_code text,
    last_tested_at timestamptz,
    created_at timestamptz not null,
    updated_at timestamptz not null,
    configuration_updated_at timestamptz not null default now(),
    constraint pdns_servers_environment_name_key unique (environment_id, name),
    constraint pdns_servers_environment_id_fkey foreign key (environment_id)
        references izena.environments (id) on delete restrict
);
