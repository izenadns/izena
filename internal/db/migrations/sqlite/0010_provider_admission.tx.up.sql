create table if not exists provider_admission (
    bucket text primary key not null,
    next_at bigint not null default 0,
    blocked_until bigint not null default 0
);
