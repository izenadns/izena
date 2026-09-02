comment on schema izena is 'Izena-owned application state';

create table izena.system_state (
    key text primary key,
    value bytea not null
);
