-- Historical identifiers survive deletion of the source application rows.
create table audit_events (
    id uuid_text primary key not null,
    environment_id uuid_text,
    actor_kind text not null,
    actor_id uuid_text,
    action text not null,
    resource_type text not null,
    resource_id text,
    server_id uuid_text,
    zone_id text,
    rrset_name text,
    rrset_type text,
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
    constraint audit_events_completion_check
        check ((status = 'started' and completed_at is null)
            or (status in ('succeeded', 'failed') and completed_at is not null))
);

create index audit_events_created_idx
    on audit_events (created_at desc, id desc);

create index audit_events_environment_created_idx
    on audit_events (environment_id, created_at desc, id desc);

create index audit_events_server_created_idx
    on audit_events (server_id, created_at desc, id desc);

create index audit_events_zone_created_idx
    on audit_events (zone_id, created_at desc, id desc);

create index audit_events_scope_created_idx
    on audit_events (environment_id, server_id, zone_id, created_at desc, id desc);

create index audit_events_actor_created_idx
    on audit_events (actor_id, created_at desc, id desc);

create index audit_events_request_idx
    on audit_events (request_id);

create index audit_events_census_counts_idx
    on audit_events (environment_id, action, resource_type, status);
