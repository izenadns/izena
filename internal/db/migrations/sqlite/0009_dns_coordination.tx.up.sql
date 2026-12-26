-- Times are database-clock microseconds since the Unix epoch. Zero means
-- immediately eligible or no active reservation, depending on the column.
create table server_work (
    server_id uuid_text not null references servers(id) on delete cascade,
    kind text not null check (kind in ('inventory', 'health')),
    revision bigint not null default 1,
    -- Only periodic work advances due_at. A listing fulfills requests pending at claim.
    due_at bigint not null default 0,
    retry_at bigint not null default 0,
    failures integer not null default 0,
    job_id bigint not null default 0,
    lease_until bigint not null default 0,
    running boolean not null default false,
    requested bigint not null default 0,
    primary key (server_id, kind)
);

create index server_work_due_idx on server_work (kind, due_at, server_id);

-- A record edit can leave the last observation visible as pending.
create table server_reports (
    server_id uuid_text primary key not null references servers(id) on delete cascade,
    revision bigint not null,
    job_id bigint not null,
    observed_at bigint not null,
    completed_at bigint not null,
    version integer not null,
    nonce blob not null,
    ciphertext blob not null
);

create index server_reports_age_idx on server_reports (completed_at);

-- Short-lived invalidations and live comparisons on the current catalog walk.
-- Neither clear zone IDs nor record data belong here.
create table inventory_marks (
    server_id uuid_text not null references servers(id) on delete cascade,
    zone_key text not null,
    revision bigint not null,
    signing boolean not null default false,
    withdrawn boolean not null default false,
    adding boolean not null default false,
    primary key (server_id, zone_key)
);

create table inventory_checks (
    server_id uuid_text not null references servers(id) on delete cascade,
    zone_key text not null,
    job_id bigint not null,
    identity_digest text not null,
    primary key (server_id, zone_key)
);

-- Preserve exclusion across aliases until a definite outcome or the request deadline.
create table dns_dispatch_targets (
    id uuid_text primary key not null,
    provider_id text not null,
    target_key text not null,
    zone_key text not null,
    effect text not null check (effect in ('maintenance', 'counts', 'signing', 'membership', 'create', 'delete', 'deleting')),
    deadline bigint not null
);

create index dns_dispatch_targets_lookup_idx
    on dns_dispatch_targets (provider_id, target_key, deadline);
