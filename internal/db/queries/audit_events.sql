-- name: CreateAuditEvent :one
insert into izena.audit_events (
    id, environment_id, actor_kind, actor_id, action, resource_type, resource_id,
    server_id, zone_id, rrset_name, rrset_type, status, request_id, details,
    error_code, created_at, completed_at
)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
returning id, environment_id, actor_kind, actor_id, action, resource_type, resource_id,
    server_id, zone_id, rrset_name, rrset_type, status, request_id, details,
    error_code, created_at, completed_at;

-- name: FinalizeAuditEvent :one
update izena.audit_events
set status = sqlc.arg(status),
    details = coalesce(audit_events.details, '{}'::jsonb) || coalesce(sqlc.arg(details)::jsonb, '{}'::jsonb),
    error_code = nullif(sqlc.arg(error_code)::text, ''),
    completed_at = sqlc.arg(completed_at),
    environment_id = coalesce(audit_events.environment_id, sqlc.narg(environment_id)::uuid),
    server_id = coalesce(audit_events.server_id, sqlc.narg(server_id)::uuid),
    zone_id = coalesce(audit_events.zone_id, sqlc.narg(zone_id)::text),
    resource_id = coalesce(audit_events.resource_id, sqlc.narg(resource_id)::text)
where id = sqlc.arg(id)
  and audit_events.status = 'started'
returning id, environment_id, actor_kind, actor_id, action, resource_type, resource_id,
    server_id, zone_id, rrset_name, rrset_type, status, request_id, details,
    error_code, created_at, completed_at;

-- name: ListAuditEvents :many
select id, environment_id, actor_kind, actor_id, action, resource_type, resource_id,
    server_id, zone_id, rrset_name, rrset_type, status, request_id, details,
    error_code, created_at, completed_at
from izena.audit_events
where ($1::uuid is null or environment_id = $1)
  and ($2::uuid is null or server_id = $2)
  and ($3::uuid is null or actor_id = $3)
  and (nullif($14::text, '') is null or actor_kind = $14::text)
  and (nullif($4::text, '') is null or action = $4::text)
  and (nullif($5::text, '') is null or resource_type = $5::text)
  and (nullif($6::text, '') is null or status = $6::text)
  and (nullif($7::text, '') is null or zone_id = $7::text)
  and (nullif($8::text, '') is null or strpos(lower(concat_ws(' ', action, resource_type, resource_id, zone_id, rrset_name, rrset_type, details::text)), lower($8::text)) > 0)
  and ($9::timestamptz is null or created_at >= $9)
  and ($10::timestamptz is null or created_at < $10)
  and ($11::timestamptz is null or (created_at, id) < ($11, $12::uuid))
order by created_at desc, id desc
limit $13;
