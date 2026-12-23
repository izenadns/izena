-- A restart can repeat the committed DDL before Bun records this revision.
-- Preserve any existing work.
-- Times are database-clock microseconds since the Unix epoch. Zero means
-- immediately eligible or no active reservation, depending on the column.
create table if not exists server_work (
    server_id uuid_text not null references servers(id) on delete cascade,
    kind text not null check (kind in ('inventory', 'health')),
    generation bigint not null default 1,
    due_at bigint not null default 0,
    periodic_at bigint not null default 0,
    dirty_since bigint not null default 0,
    last_end bigint not null default 0,
    retry_at bigint not null default 0,
    failures integer not null default 0,
    job_id bigint not null default 0,
    lease_until bigint not null default 0,
    running boolean not null default false,
    mutation_id uuid_text,
    report_hidden_by uuid_text,
    requested bigint not null default 0,
    primary key (server_id, kind)
);

create index if not exists server_work_due_idx on server_work (kind, due_at, server_id);

create index if not exists server_work_mutation_idx on server_work (mutation_id) where mutation_id is not null;

insert into server_work (server_id, kind)
select id, 'health' from servers
union all
select id, 'inventory' from servers where true
on conflict (server_id, kind) do nothing;

-- A record edit can leave the last observation visible as pending.
create table if not exists server_reports (
    server_id uuid_text primary key not null references servers(id) on delete cascade,
    generation bigint not null,
    job_id bigint not null,
    observed_at bigint not null,
    completed_at bigint not null,
    version integer not null,
    nonce blob not null,
    ciphertext blob not null
);

create index if not exists server_reports_age_idx on server_reports (completed_at);

-- Suppress stale reports across aliases during a provider write.
create table if not exists dns_dispatch_targets (
    id uuid_text primary key not null,
    provider_id text not null,
    target_key text not null,
    zone_key text not null,
    deadline bigint not null
);

create index if not exists dns_dispatch_targets_lookup_idx
    on dns_dispatch_targets (provider_id, target_key, deadline);
