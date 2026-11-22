create table browser_flows (
    flow_hash blob primary key not null check (length(flow_hash) = 32),
    generation bigint not null default 0 check (generation >= 0),
    updated_at timestamp not null
);

create table sessions (
    token_hash blob primary key not null,
    user_id uuid_text not null,
    csrf_secret blob not null,
    expires_at timestamp not null,
    dex_session_id text not null,
    browser_flow_hash blob not null references browser_flows(flow_hash),
    constraint sessions_user_id_fkey foreign key (user_id)
        references users (id) on delete cascade
);

create table login_states (
    state_hash blob primary key not null,
    nonce blob not null,
    pkce_verifier_ciphertext blob not null,
    pkce_verifier_nonce blob not null,
    return_path text not null,
    expires_at timestamp not null,
    binding_hash blob not null check (length(binding_hash) = 32),
    browser_flow_hash blob not null,
    flow_generation bigint not null check (flow_generation >= 0)
);

create index sessions_user_idx
    on sessions (user_id);

create index sessions_expiry_idx
    on sessions (expires_at);

create index login_states_expiry_idx
    on login_states (expires_at);

create index sessions_browser_flow_idx
    on sessions (browser_flow_hash);

create table authentication_admission (
    bucket blob primary key not null check (length(bucket) = 32),
    window_end timestamp not null,
    attempts integer not null check (attempts > 0)
);

create index authentication_admission_expiry_idx
    on authentication_admission (window_end);
