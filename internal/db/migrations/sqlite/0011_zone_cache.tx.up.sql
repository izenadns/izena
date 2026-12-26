-- An empty payload reserves one live read. Expiry uses database microseconds.
create table zone_cache (
    server_id uuid_text not null references servers(id) on delete cascade,
    zone_key text not null,
    id uuid_text not null unique,
    revision text not null,
    refreshing boolean not null,
    expires_at bigint not null,
    nonce blob,
    ciphertext blob,
    primary key (server_id, zone_key)
);
