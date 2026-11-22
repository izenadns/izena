create table api_tokens (
    id uuid_text primary key not null,
    service_account_id uuid_text,
    name text not null,
    created_at timestamp not null,
    user_id uuid_text references users(id) on delete cascade,
    disabled_at timestamp,
    status text not null check (status in ('provisioning', 'active', 'disabled', 'revoking')),
    grants json_text not null default '[]',
    check ((status in ('disabled', 'revoking')) = (disabled_at is not null)),
    check (json_type(grants) = 'array'),
    constraint api_tokens_service_account_id_fkey foreign key (service_account_id)
        references service_accounts (id) on delete cascade,
    constraint api_tokens_one_owner check ((service_account_id is null) <> (user_id is null))
);

create index api_tokens_user_id_idx on api_tokens (user_id, id)
    WHERE user_id is not null;

create index api_tokens_service_account_active_idx
    on api_tokens (service_account_id)
    WHERE service_account_id is not null and status = 'active';

create index api_tokens_user_active_idx
    on api_tokens (user_id)
    WHERE user_id is not null and status = 'active';
