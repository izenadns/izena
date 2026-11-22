create table environments (
    id uuid_text primary key not null,
    name text not null,
    created_at timestamp not null,
    updated_at timestamp not null
);
