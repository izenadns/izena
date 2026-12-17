-- One installation-wide exporter. Keep the epoch across owner handovers.
create table if not exists census_publisher (
    id integer primary key check (id = 1),
    owner uuid_text,
    epoch bigint not null default 0,
    expires_at bigint not null default 0
);

insert into census_publisher (id) values (1) on conflict (id) do nothing;
