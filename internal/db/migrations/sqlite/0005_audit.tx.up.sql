-- Historical identifiers survive deletion of the source application rows.
create table audit_events (
    id uuid_text primary key not null,
    environment_id uuid_text,
    actor_kind text not null,
    actor_id uuid_text,
    action text not null,
    resource_type text not null,
    resource_id text,
    parent_kind text,
    parent_id uuid_text,
    item_id text,
    status text not null,
    request_id text not null,
    details json_text not null default '{}',
    error_code text,
    created_at timestamp not null,
    completed_at timestamp,
    constraint audit_events_details_size_check check (json_valid(details) and length(cast(details as blob)) <= 65536),
    constraint audit_events_status_check check (status in ('started', 'succeeded', 'failed')),
    constraint audit_events_actor_kind_check check (actor_kind in ('user', 'service_account', 'system')),
    constraint audit_events_actor_reference_check
        check ((actor_kind = 'system' and actor_id is null)
            or (actor_kind in ('user', 'service_account') and actor_id is not null)),
    constraint audit_events_parent_check check ((parent_kind is null) = (parent_id is null)),
    constraint audit_events_completion_check
        check ((status = 'started' and completed_at is null)
            or (status in ('succeeded', 'failed') and completed_at is not null))
);

create index audit_events_created_idx
    on audit_events (created_at desc, id desc);

create index audit_events_environment_created_idx
    on audit_events (environment_id, created_at desc, id desc);

create index audit_events_parent_created_idx
    on audit_events (parent_kind, parent_id, created_at desc, id desc);

create index audit_events_item_created_idx
    on audit_events (item_id, created_at desc, id desc);

create index audit_events_scope_created_idx
    on audit_events (environment_id, parent_kind, parent_id, item_id, created_at desc, id desc);

create index audit_events_actor_created_idx
    on audit_events (actor_id, created_at desc, id desc);

create index audit_events_request_idx
    on audit_events (request_id);

create index audit_events_census_counts_idx
    on audit_events (environment_id, action, resource_type, status);
