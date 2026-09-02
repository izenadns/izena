create table izena.api_tokens (
    id uuid primary key,
    service_account_id uuid,
    name text not null,
    created_at timestamptz not null,
    user_id uuid references izena.users(id) on delete cascade,
    disabled_at timestamptz,
    status text not null check (status in ('provisioning', 'active', 'disabled', 'revoking')),
    grants jsonb not null default '[]',
    check ((status in ('disabled', 'revoking')) = (disabled_at is not null)),
    check (jsonb_typeof(grants) = 'array'),
    constraint api_tokens_service_account_id_fkey foreign key (service_account_id)
        references izena.service_accounts (id) on delete cascade,
    constraint api_tokens_one_owner check ((service_account_id is null) <> (user_id is null))
);

create index api_tokens_user_id_idx on izena.api_tokens (user_id, id)
    where user_id is not null;

create index api_tokens_service_account_active_idx
    on izena.api_tokens (service_account_id)
    where service_account_id is not null and status = 'active';

create index api_tokens_user_active_idx
    on izena.api_tokens (user_id)
    where user_id is not null and status = 'active';
