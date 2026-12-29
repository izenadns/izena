create table sessions (
    dex_session_id text primary key check (dex_session_id <> ''),
    user_id uuid not null,
    csrf_secret bytea not null check (octet_length(csrf_secret) = 32),
    expires_at timestamptz not null,
    browser_flow_hash bytea not null unique check (octet_length(browser_flow_hash) = 32),
    constraint sessions_user_id_fkey foreign key (user_id)
        references users (id) on delete cascade
);

create table login_states (
    state_hash bytea primary key check (octet_length(state_hash) = 32),
    return_path text not null,
    expires_at timestamptz not null,
    browser_flow_hash bytea not null check (octet_length(browser_flow_hash) = 32)
);

create index sessions_user_idx
    on sessions (user_id);

create index sessions_expiry_idx
    on sessions (expires_at);

create index login_states_expiry_idx
    on login_states (expires_at);

create index login_states_browser_flow_idx
    on login_states (browser_flow_hash);

create table authentication_admission (
    bucket bytea primary key check (octet_length(bucket) = 32),
    window_end timestamptz not null,
    attempts integer not null check (attempts > 0)
);

create index authentication_admission_expiry_idx
    on authentication_admission (window_end);
