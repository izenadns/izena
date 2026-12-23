-- An empty payload reserves one live read. Times use database microseconds.
create table if not exists zone_cache (
    server_id uuid_text not null references servers(id) on delete cascade,
    zone_key text not null,
    id uuid_text not null unique,
    revision text not null,
    refreshing boolean not null,
    started_at bigint not null,
    expires_at bigint not null,
    nonce blob,
    ciphertext blob,
    primary key (server_id, zone_key)
);
