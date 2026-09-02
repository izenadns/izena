create table izena.browser_flows (
    flow_hash bytea primary key check (octet_length(flow_hash) = 32),
    generation bigint not null default 0 check (generation >= 0),
    updated_at timestamptz not null
);

create table izena.sessions (
    token_hash bytea primary key,
    user_id uuid not null,
    csrf_secret bytea not null,
    expires_at timestamptz not null,
    dex_session_id text not null,
    browser_flow_hash bytea not null references izena.browser_flows(flow_hash),
    constraint sessions_user_id_fkey foreign key (user_id)
        references izena.users (id) on delete cascade
);

create table izena.login_states (
    state_hash bytea primary key,
    nonce bytea not null,
    pkce_verifier_ciphertext bytea not null,
    pkce_verifier_nonce bytea not null,
    return_path text not null,
    expires_at timestamptz not null,
    binding_hash bytea not null check (octet_length(binding_hash) = 32),
    browser_flow_hash bytea not null,
    flow_generation bigint not null check (flow_generation >= 0)
);

create index sessions_user_idx
    on izena.sessions (user_id);

create index sessions_expiry_idx
    on izena.sessions (expires_at);

create index login_states_expiry_idx
    on izena.login_states (expires_at);

create index sessions_browser_flow_idx
    on izena.sessions (browser_flow_hash);

create table izena.authentication_admission (
    bucket bytea primary key check (octet_length(bucket) = 32),
    window_end timestamptz not null,
    attempts integer not null check (attempts > 0)
);

create index authentication_admission_expiry_idx
    on izena.authentication_admission (window_end);
